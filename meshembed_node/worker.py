"""Main daemon loop: register → poll → encode → report.

Exponential backoff when there is no work: 1s → 2s → 4s … → poll_max_s.
Resets to poll_min_s as soon as a job arrives.
"""
from __future__ import annotations

import json
import logging
import os
import platform
import sys
import re
import threading
import time
import uuid
from typing import Any, Dict, List, Optional

import psutil
import requests

from pathlib import Path

from . import os_restart_duty
from . import pause as _pause
from .config import Config
from .sealed_flag import sealed_mismatch_word
from .encoder import Encoder, GPU_MODEL, embed_room_ok, room_check_on, vram_free_mb, configured_precision

log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Graceful drain. SIGTERM (systemd stop / docker stop / OTA restart) and SIGINT
# (Ctrl-C) set this event instead of killing the process mid-encode. The run
# loop then: finishes the subjob in flight, reports its result, and exits before
# pulling more work. Without this, stopping a node mid-job orphaned the subjob —
# the backend timed it out and the operator took an availability/reputation hit
# for a clean shutdown they initiated.
# ---------------------------------------------------------------------------
_DRAIN = threading.Event()
# L2: the owner asked for a restart from the dashboard (one-shot restart_now on
# the poll). Set together with _DRAIN, so no new work is taken; run() restarts
# the process once every worker has finished what it held.
_RESTART = threading.Event()

# The drain is BOUNDED. Finishing the subjob in flight is right for an embedding
# chunk (seconds), but a CPU generation item can run for minutes, and a service
# manager does not wait: systemd sends SIGKILL after TimeoutStopSec (90 s),
# launchd after ExitTimeOut (20 s). On 186 (2026-10-01) the node held 9.7 GB, part
# of it swapped, and was force-killed mid-item, so the item sat until its timeout.
# Now the first signal also starts a watchdog: if the process is still alive after
# DRAIN_GRACE_S, it tells the backend it holds nothing (the heartbeat contract
# releases the item at once, so it retries on another node) and exits hard. The
# OS frees the model; Python finalisers that could block on it are skipped.
def _drain_grace(raw: Optional[str], default: float = 15.0) -> float:
    """The grace in seconds; a typo or nonsense in the environment means the
    default, never a daemon that cannot start (auditor nit, RC 0753457)."""
    try:
        v = float(raw) if raw not in (None, "") else default
    except ValueError:
        return default
    return v if 0 < v < float("inf") else default


DRAIN_GRACE_S = _drain_grace(os.environ.get("MESHEMBED_DRAIN_GRACE_S"))


def _drain_watchdog(cfg: "Config", grace: float, _exit=os._exit, code=0) -> None:
    """Hard bound on shutdown: sleep `grace`, then release what is held and exit.
    Runs on a daemon thread, so a drain that completes first simply ends the
    process and this never fires."""
    time.sleep(grace)
    held = sorted(s for s in list(_HELD.values()) if s)
    if held:
        log.warning("drain: %d subjob(s) still running after %.0f s -- releasing them "
                    "to the backend and exiting", len(held), grace)
        try:
            _post(cfg.backend_url, "/node_heartbeat",
                  {"node_id": cfg.node_id, "process_boot_id": PROCESS_BOOT_ID, "holding": []},
                  cfg.api_key, timeout=5)
        except Exception as exc:
            log.warning("drain: release heartbeat failed (%s); the backend releases "
                        "the work when heartbeats stop", exc)
    else:
        log.warning("drain: still alive %.0f s after the stop signal -- exiting", grace)
    for h in logging.getLogger().handlers:
        try:
            h.flush()
        except Exception:
            pass
    _exit(code() if callable(code) else code)     # the code is read when it fires, not when it was started


def _install_drain_handlers(cfg: Optional["Config"] = None) -> None:
    """Route SIGTERM/SIGINT to the drain event (best-effort: signal handlers can
    only be installed from the main thread). With `cfg` (the daemon), the first
    signal also starts the bounded-drain watchdog."""
    import signal

    def _on_signal(signum, _frame):  # noqa: ANN001
        if _DRAIN.is_set():
            from . import os_restart_duty as _rd
            if _rd.take_first_signal():     # our own restart's drain: this is the first signal; the code goes back to 0
                log.warning("drain: signal %s during the OS restart's drain -- leaving with 0 after it", signum)
                if cfg is not None:
                    threading.Thread(target=_drain_watchdog, args=(cfg, DRAIN_GRACE_S),
                                     name="meshembed-drain-watchdog", daemon=True).start()
                return
            log.warning("drain: second signal (%s) — exiting immediately", signum)  # second signal -> the operator wants out NOW
            raise SystemExit(0)
        log.warning(
            "drain: signal %s received — finishing the current subjob (up to %.0f s), "
            "then exiting", signum, DRAIN_GRACE_S,
        )
        _DRAIN.set()
        if cfg is not None:
            threading.Thread(target=_drain_watchdog, args=(cfg, DRAIN_GRACE_S),
                             name="meshembed-drain-watchdog", daemon=True).start()

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(sig, _on_signal)
        except (ValueError, OSError) as exc:  # not main thread / unsupported
            log.debug("drain: could not install handler for %s: %s", sig, exc)


def exit_after_drain(_exit=os._exit) -> None:
    """End the daemon process after run() has returned from a completed drain.

    Returning normally runs full interpreter finalisation while the daemon
    threads (heartbeat, GPU power, cpu_load) are still alive and torch/CUDA and
    llama-cpp are loaded. On 187 (M60, 2026-10-17) that aborted with a core dump
    (SIGABRT) at stop, and an earlier stop took 84 s. The work is reported and
    nothing is held at this point, so exit the way the drain watchdog does:
    flush the log handlers and skip the native finalisers. The code is 0, or the OS restart's 4 (os_restart_duty)."""
    from . import os_restart_duty as _rd
    code = _rd.exit_code()
    for h in logging.getLogger().handlers:
        try:
            h.flush()
        except Exception:
            pass
    _exit(code)


def _sleep_or_drain(seconds: float) -> bool:
    """Interruptible sleep. Returns True if a drain was requested (so the caller
    should stop) — otherwise sleeps the full interval and returns False. Using
    this instead of time.sleep() means shutdown is immediate rather than waiting
    out a poll backoff of up to poll_max_s."""
    return _DRAIN.wait(timeout=seconds)


def _ram_free_mb() -> int:
    """Memory a new allocation can count on: host MemAvailable, capped by this
    process's cgroup budget where there is one (meshembed_node.membudget)."""
    try:
        from .membudget import available_mb
        return available_mb()
    except Exception:
        return int(psutil.virtual_memory().available / 1024 / 1024)


def _hardware_info() -> Dict[str, Any]:
    """Best-effort, comprehensive machine inventory. Sent as a JSONB blob so we
    can collect as much as possible without a column per field. Every probe is
    wrapped so a failure on one platform never breaks register/poll."""
    hw: Dict[str, Any] = {}
    try:
        # B2 step 2: the backend refuses "only when idle" where this is false.
        from .resources import idle_measurable
        hw["idle_measurable"] = idle_measurable()
    except Exception:
        hw["idle_measurable"] = False
    try:
        hw["os"] = platform.system()              # Linux | Darwin | Windows
        hw["os_version"] = platform.release()
        hw["os_pretty"] = platform.platform()
        hw["arch"] = platform.machine()           # x86_64 | arm64 | ...
        hw["hostname"] = platform.node()
        hw["python"] = platform.python_version()
    except Exception:
        pass
    try:
        hw["cpu_model"] = platform.processor() or platform.machine()
        hw["cpu_cores_physical"] = psutil.cpu_count(logical=False)
        hw["cpu_cores_logical"] = psutil.cpu_count(logical=True)
    except Exception:
        pass
    try:
        vm = psutil.virtual_memory()
        hw["ram_total_mb"] = int(vm.total / 1024 / 1024)
        hw["ram_free_mb"] = int(vm.available / 1024 / 1024)
    except Exception:
        pass
    # NOTE: we deliberately do NOT report disk usage. It's the operator's
    # machine -- MeshEmbed doesn't surveil their free space. The operator
    # declares the field of play explicitly (which models, how much, when);
    # disk capacity is theirs to manage when they pick the models a node serves.
    try:
        hw["gpu_model"] = GPU_MODEL
        hw["vram_free_mb"] = vram_free_mb()
    except Exception:
        pass
    # What the daemon may really use (cgroup limits, swap, pressure), next to the
    # host figures above: the host said a 7B fit on N-23711, its 6 GB unit did not.
    try:
        from .membudget import report
        from .llm import CACHE_DIR
        hw["memory"] = report(cache_dir=CACHE_DIR)
    except Exception:
        pass
    # Inside hardware_info, which the backend already stores on every poll (no schema
    # change): the install summary (docs/DESIGN_NODE_MAINTENANCE_2026-10-14.md -- python,
    # tool, pip, runtime present; strings/bools only) and, when active, safe mode
    # (docs/DESIGN_CPU_FEATURE_GUARD_2026-10-14.md). Hints for the fleet view.
    # one reported field per computer: can ML-DSA, and the cryptography version (auditor MAIN 13:04:17Z point 2):
    # in the poll, which the backend stores on every poll; not in the registration (its form drops unknown fields)
    try:
        from .mldsa_probe import ml_dsa_capability as _ml_dsa_capability
        hw["ml_dsa"] = _ml_dsa_capability()
    except Exception:
        pass
    try:
        from .install_manifest import summary as _install_summary
        _ins = _install_summary()
        if _ins:
            hw["install"] = _ins
        from . import safe_mode as _safe
        _sm = _safe.report()
        if _sm:
            hw["safe_mode"] = _sm
        from . import admin_token as _at                # FX-4-W: the closed code the backend can count (Windows only)
        _atc = _at.last()
        if _atc:
            hw["admin_token"] = _atc
        from . import restricted_relaunch as _rr        # W4-Q2: the parent's outcome, its OWN key, a value of the closed tuple only (never admin_token)
        _rrc = _rr.child_report(sys.argv)
        if _rrc:
            hw[_rr.HW_KEY] = _rrc
    except Exception:
        pass
    # Admission hint (DESIGN_LOAD_AWARE_NODES (2)): the cores the host's own work leaves idle.
    try:
        from .cpu_load import idle_cores as _idle_cores
        _ic = _idle_cores()
        if _ic is not None:
            hw["cpu_idle_cores"] = round(_ic, 1)
    except Exception:
        pass
    # Laptop signal: lets the backend treat an IP/country change as travel
    # (warn + downgrade eligibility) rather than theft (eject). Best-effort;
    # omitted when undeterminable.
    lap = _is_laptop()
    if lap is not None:
        hw["is_laptop"] = lap
    # Router R4 (auditor 2026-10-21 20:05Z): is_laptop is a CLAIM, so the backend corroborates "desktop" with an
    # explicit battery report -- present / plugged as psutil sees them. Omitted when psutil cannot tell (the backend
    # then keeps the node a laptop: a missing report is never "desktop").
    bat = _battery_report()
    if bat is not None:
        hw["battery"] = bat
    try:
        # M2 #5a (D6): split capability only from the ROOT launcher's ready.json.
        from .split_handoff import ready as _split_ready
        hw["split"] = _split_ready()
        if hw["split"].get("ready"):
            from .split_engine import status as _engine_status
            hw["split"]["engine"] = _engine_status()          # #5b: which plan's engine is up
    except Exception:
        hw["split"] = {"ready": False, "code": "error"}
    ph = _path_heal_report()
    if ph:
        hw["path_heal"] = ph                                  # PATH-LIMIT HT-3: the root heal timer's counts + flags
    # S-D: the serve claim (the backend routes only on a live signed plan, SD-d)
    try:
        if _SERVE_DUTY is not None:
            from .serve_client import STREAM_ADVERT
            hw["serve"] = dict(_SERVE_DUTY.status(), stream=STREAM_ADVERT)   # EP1: this daemon answers in frames
        else:
            hw["serve"] = {"ready": False, "reason": _SERVE_OFF}
    except Exception:
        hw["serve"] = {"ready": False, "reason": "error"}
    # CANARY-HOLD (b): this daemon honours unload_models (an older one never receives it). CH-N1: guarded, so a
    # non-dict serve status can never make _hardware_info raise (every poll would fail: the v0.3.79 class)
    if isinstance(hw.get("serve"), dict):
        hw["serve"] = dict(hw["serve"], unload=1)
    # SELF-REPORT (C): the node describes itself (swap setting, CPU flags, libc, link, cards). Read in the background by
    # the cache; this call never waits for a read, and a failure leaves the inventory as it was.
    try:
        sr = _self_report_block()
        if sr:
            hw["self_report"] = sr
    except Exception as exc:
        log.debug("self-report omitted: %s", type(exc).__name__)
    return hw


_SELF_REPORT_CACHE = None


def _self_report_block() -> Dict[str, Any]:
    """Returns the last self-report at once ({} until the first background read completes)."""
    global _SELF_REPORT_CACHE
    from . import self_report
    import platform as _platform
    if _SELF_REPORT_CACHE is None:
        _SELF_REPORT_CACHE = self_report.SelfReportCache(_platform.system())
    return _SELF_REPORT_CACHE.get()


UNLOAD_MODELS_MAX = 8


def _unload_ids(value) -> List[str]:
    """CANARY-HOLD (b): the backend's unload_models, as a CLAIM channel toward the node: a list of catalogue LLM ids
    only (anything else ignored: not a list, not a string, not in the catalogue), deduplicated, at most
    UNLOAD_MODELS_MAX."""
    if not isinstance(value, list):
        return []
    from .llm import spec_for
    out: List[str] = []
    for mid in value[:UNLOAD_MODELS_MAX]:
        if isinstance(mid, str) and mid not in out and spec_for(mid) is not None:
            out.append(mid)
    return out


def _battery_report() -> Optional[dict]:
    """{"present": False} when psutil reports no battery; {"present": True, "plugged": bool|None} when it does;
    None when the platform or psutil cannot sense batteries at all."""
    if not hasattr(psutil, "sensors_battery"):
        return None
    try:
        b = psutil.sensors_battery()
    except Exception:
        return None
    if b is None:
        return {"present": False}
    plugged = getattr(b, "power_plugged", None)
    return {"present": True, "plugged": plugged if isinstance(plugged, bool) else None}


def _is_laptop() -> Optional[bool]:
    """Best-effort laptop/portable detection. A present battery is the strongest
    cross-platform signal (psutil works on Linux/Windows/macOS); fall back to the
    DMI chassis type on Linux. Returns None when undeterminable."""
    try:
        if psutil.sensors_battery() is not None:
            return True
    except Exception:
        pass
    try:
        if platform.system() == "Linux":
            with open("/sys/class/dmi/id/chassis_type") as f:
                ct = int(f.read().strip())
            # SMBIOS chassis types: 8 portable, 9 laptop, 10 notebook,
            # 11 hand-held, 12 docking, 14 sub-notebook, 30 tablet,
            # 31 convertible, 32 detachable.
            return ct in (8, 9, 10, 11, 12, 14, 30, 31, 32)
    except Exception:
        pass
    return None


# Why this daemon is not pulling work right now (None = it is). Set by the
# worker loop, sent on every heartbeat (design B2 step 2): the backend keeps the
# latest value only, shows it to the machine's owner, and treats it as a hint.
GATE_REASONS = ("on_battery", "battery_low", "too_hot", "ram_cap", "owner_active",
                "idle_unknown", "busy", "owner_memory")          # OWNER-MEM (0.3.95): the owner's programs need memory
_GATE: Optional[str] = None
# The node's resource_limits as last returned by a heartbeat. A gated daemon
# does not poll, so without this it would never learn that the owner turned
# idle-only off. _UNSET = the backend did not send them (older backend).
_UNSET = object()
_HB_LIMITS: Any = _UNSET


def _should_pause(limits: Optional[Dict[str, Any]]) -> bool:
    """True when the daemon should NOT pull work this cycle."""
    return _gate_reason(limits) is not None


def _gate_reason(limits: Optional[Dict[str, Any]]) -> Optional[str]:
    """None when the daemon may pull work this cycle, else the reason
    (one of GATE_REASONS).

    OWNER-MEM (0.3.95): while the owner's memory act lasts, the reason is owner_memory, checked before every other rule.
    What is in hand finishes; no new work is pulled.

    Two different rules live here and they are not the same thing:

    1. THE CEILING (`max_ram_gb`): the owner said we may use at most this much
       memory. Over it we stop pulling, whatever else is true -- this is the
       lend envelope being enforced rather than promised
       (docs/NODE_RESOURCE_CAP.md). The CPU half of the envelope is applied
       continuously by `resources.apply_cpu_cap`, not here: capping cores does
       not need us to stop, it needs us to use fewer.
    2. THE BACK-OFF (`pause_when_busy`): the owner is actively using the box
       beyond the headroom they reserved, so yield until they are done.
    3. THE POWER GUARD (laptops): on battery, never. Unconditional -- it is
       not part of the envelope the owner negotiates, because a flat battery
       is not a resource we are entitled to spend at any cap.
    """
    from . import owner_memory_duty as _omd
    if _omd.gated():                             # level 2 only (auditor-3 17:47:44Z): level 1 pulls no gate word
        return "owner_memory"

    from .resources import over_ram_cap, power_block_reason

    # Checked FIRST and regardless of `pause_when_busy`: a laptop on battery
    # must not work even for an operator who never configured a reservation,
    # which is most of them.
    power = power_block_reason(limits)
    if power is not None:
        log.info("power guard (%s) -- not pulling work this cycle", power)
        return power if power in GATE_REASONS else "on_battery"
    # Heat: above the ceiling, stop pulling until it comes down. Unknown is
    # not hot. The owner hears the fan long before any metric shows it.
    from .resources import too_hot
    hot = too_hot(limits)
    if hot is not None:
        log.info("thermal guard (%.0f C) -- not pulling work this cycle", hot)
        return "too_hot"

    over = over_ram_cap(limits)
    if over is not None:
        log.info("RAM ceiling reached (%.2f GB >= %s GB) — not pulling work this cycle",
                 over, limits.get("max_ram_gb"))
        return "ram_cap"

    # Only when idle (B2 step 2): the owner's explicit choice. The item in
    # progress is never interrupted -- this is checked before pulling only.
    from .resources import idle_only_block
    idle_block = idle_only_block(limits)
    if idle_block is not None:
        log.info("only-when-idle (%s) -- not pulling work this cycle", idle_block)
        return idle_block

    if not limits or not limits.get("pause_when_busy"):
        return None
    # The owner's reserve protects the OWNER. Nobody at the keyboard for ten
    # minutes means the load is a backup, an update, a render -- not a person
    # we would be slowing down -- so the reserve does not apply. Unknown idle
    # time never counts as away.
    from .resources import human_is_away
    if human_is_away(limits):
        return None
    try:
        cpu_pct = psutil.cpu_percent(interval=0.3)          # whole-system %
        cores = psutil.cpu_count() or 1
        avail_gb = psutil.virtual_memory().available / 1024 ** 3
    except Exception:
        return None  # never block the loop on a metrics hiccup
    reserve_cores = limits.get("reserve_cpu_cores")
    reserve_ram = limits.get("reserve_ram_gb")
    idle_cores = (100.0 - cpu_pct) / 100.0 * cores
    if reserve_cores and idle_cores < float(reserve_cores):
        return "busy"                                       # owner needs the CPU
    if reserve_ram and avail_gb < float(reserve_ram):
        return "busy"                                       # owner needs the RAM
    # pause_when_busy with no explicit reserve -> generic high-load guard.
    if not reserve_cores and not reserve_ram and cpu_pct > 75.0:
        return "busy"
    return None


def _headers(api_key: str) -> Dict[str, str]:
    return {"X-API-Key": api_key, "Content-Type": "application/json"}


def _post_dated(base: str, path: str, payload: dict, api_key: str, timeout: int = 60):
    """P-3 (auditor-3 05:05:15Z): like _post, but also returns the response's Date header and the local time the response
    arrived. Used ONLY for the probe's plan fetch, so the skew check reads the Date from the same response that carried the plan."""
    resp = requests.post(f"{base}{path}", json=payload, headers=_headers(api_key), timeout=timeout, allow_redirects=False)
    arrived = time.time()
    _refuse_redirect(resp)
    resp.raise_for_status()
    return resp.json(), resp.headers.get("Date"), arrived


def _refuse_redirect(resp) -> None:
    """AGENT-FOLLOWS-REDIRECTS (auditor MAIN 2027-01-01 15:38:46Z): a redirect is an error. The key is never
    sent on to another address; the calls below say allow_redirects=False, and this names the refusal."""
    if 300 <= int(getattr(resp, "status_code", 0) or 0) < 400:
        raise RuntimeError("the backend answered with a redirect; nothing was sent on.")


def _post(base: str, path: str, payload: dict, api_key: str, timeout: int = 60) -> dict:
    resp = requests.post(
        f"{base}{path}", json=payload, headers=_headers(api_key), timeout=timeout, allow_redirects=False
    )
    _refuse_redirect(resp)
    resp.raise_for_status()
    return resp.json()


def _compute_daemon_files_sha() -> str:
    """sha256 across the canonical files of THIS installed daemon.

    Walks the `meshembed_node` package directory, hashes every `.py`
    file's contents (sorted by path, NUL-delimited), and returns the
    overall digest. The backend cross-references against a "blessed"
    list per release tag; any modification to the package source ->
    sha mismatch -> backend ejects this node.

    What this catches: an operator who edits `encoder.py` to add a
    logging line. It does NOT catch sidecar inspection (strace, gdb,
    eBPF, /proc/<pid>/mem) -- that's documented in COUNTERMEASURES.md.
    """
    import hashlib
    import os
    here = os.path.dirname(os.path.abspath(__file__))
    h = hashlib.sha256()
    files = []
    for root, _dirs, names in os.walk(here):
        for n in names:
            if n.endswith(".py"):
                files.append(os.path.join(root, n))
    for path in sorted(files):
        rel = os.path.relpath(path, here).encode()
        h.update(rel + b"\x00")
        with open(path, "rb") as f:
            h.update(f.read())
        h.update(b"\x00")
    return h.hexdigest()


def _security_flags() -> dict:
    """Report the security-relevant SELF-OVERRIDES this daemon is running with.

    Each of these env vars intentionally WEAKENS a supply-chain / anti-rollback
    control and is legitimate only as a brief recovery escape hatch. Left set
    persistently, the node will (e.g.) pull UNSIGNED code on its next OTA. The
    backend cannot see the node's environment, so the node self-reports and the
    backend raises an advisory security event an operator can see and act on.
    Only flags that are ACTIVE are included ({} == clean). Read from the daemon's
    OWN live environment, so a value set in the systemd unit / .env is caught."""
    flags: dict = {}
    if os.environ.get("MESHEMBED_ALLOW_UNSIGNED_INSTALLER", "0") == "1":
        flags["allow_unsigned_installer"] = True
    if os.environ.get("MESHEMBED_ALLOW_DOWNGRADE", "0") == "1":
        flags["allow_downgrade"] = True
    return flags


def _register(cfg: Config, installed_models: Optional[list] = None) -> Optional[int]:
    """Register the node and return the assigned node_number (or None on failure)."""
    payload = {
        "node_id":       cfg.node_id,
        "status":        "idle",
        "gpu_model":     GPU_MODEL,
        "vram_free_mb":  vram_free_mb(),
        # cgroup-aware since v0.3.72: min(host MemAvailable, the unit's memory budget).
        "ram_free_mb":   _ram_free_mb(),
        "max_chunks":    cfg.max_chunks,
        "tier":          "B",
        "agent_version": cfg.agent_version,
        # OS reporting — "Linux" | "Darwin" | "Windows" + kernel/release.
        "os":            platform.system(),
        "os_version":    platform.release(),
        # Comprehensive machine inventory (JSONB blob; see _hardware_info).
        "hardware":      _hardware_info(),
        "node_pubkey":   cfg.node_pubkey,
        # Option B Phase 1A — X25519 encryption pubkey for end-to-end
        # client->daemon payload encryption (confidential + restricted
        # tiers). Phase 1B wires the pre-assignment flow that uses this.
        "encryption_pubkey": cfg.encryption_pubkey,
        # Inference precision actually in force (fp32|fp16|int8). Lets the
        # backend pick the matching canary reference instead of always
        # comparing against the fp32 one. Absent on older daemons -> fp32.
        "precision": configured_precision(),
        # 2026-08-16 SECLAB macOS#4 / Pentest#7: self-report any active
        # signature/anti-rollback SELF-OVERRIDE so the backend is no longer
        # blind to a node persistently running with verification disabled.
        # {} == clean; the backend raises an advisory event on any active flag.
        "security_flags": _security_flags(),
    }
    # Stage 1.5 multimodel: tell the backend exactly which models are
    # loaded. Sending this field (even as []) flips the node into strict
    # mode -- the scheduler will only route work for the listed models.
    if installed_models is not None:
        payload["installed_models"] = installed_models
        _sf = _serve_file_models()
        if _sf is not None:
            payload["serve_file_models"] = _sf              # HASFILE (0.3.87): a SEPARATE claim, never inside installed_models
    # Agent attestation (2026-05-22): sha256 across our own package
    # source. Backend cross-checks against the "blessed" list for this
    # agent_version and ejects on mismatch.
    payload["daemon_files_sha"] = _compute_daemon_files_sha()
    try:
        result = _post(cfg.backend_url, "/register_node", payload, cfg.api_key)
        node_number = result.get("node_number")
        log.info(
            "Registered: node_id=%s node_number=N-%04d pubkey=%s…",
            cfg.node_id,
            node_number or 0,
            cfg.node_pubkey[:16],
        )
        return node_number
    except Exception as exc:
        log.warning("register_node failed: %s", exc)
        return None


# How many consecutive definitive auth rejections before the daemon treats its
# enrollment as revoked and wipes itself. The backend only returns
# invalid_api_key when the key is absent or revoked -- both deliberate admin
# actions -- but a handful of retries costs ~1 minute and protects against a
# backend that is briefly serving errors during a bad deploy.
_REVOKED_STRIKES = int(os.environ.get("MESHEMBED_REVOKED_STRIKES", "5") or "5")
_revoked_strikes = 0


def _self_decommission(cfg: "Config", reason: str) -> None:
    """Wipe this node's credentials after the backend definitively rejected them.

    WHY THIS EXISTS. Deleting a node from the dashboard did not decommission it.
    The daemon kept its credentials, `/get_job` auto-registers an unknown
    node_id, and the row reappeared within seconds -- so "delete" was undone by
    the node itself. Once delete_node started revoking the node's keys, the
    daemon instead got 401 forever: `raise_for_status()` propagates out of the
    poll loop, the process exits, systemd restarts it 5s later (Restart=always),
    and it hammers a failing auth indefinitely without ever self-healing.

    Neither outcome is "erase the node and start clean", which is what deleting
    it from the UI is supposed to mean.

    So a revoked credential is treated as an instruction: move the credentials
    aside and exit. On restart the daemon finds none, and `_cmd_run` drops into
    the browser setup flow waiting for a fresh invite -- a clean node ready to
    re-enrol, with the venv and unit intact so re-enrolling is one command.

    The credentials are MOVED, not deleted. If this ever fires wrongly, the old
    identity is still on disk and recoverable; a node that has destroyed its key
    and gained nothing is a worse failure than one that stopped.
    """
    import pathlib
    import shutil

    log.error(
        "ENROLLMENT REVOKED (%s) after %d consecutive rejections. "
        "This node's credentials are no longer accepted by %s. "
        "Wiping local enrollment so the node can be re-enrolled cleanly.",
        reason, _REVOKED_STRIKES, cfg.backend_url,
    )
    try:
        env_file = pathlib.Path.home() / ".meshembed" / ".env"
        if env_file.exists():
            stamp = time.strftime("%Y%m%d-%H%M%S")
            backup = env_file.with_suffix(f".revoked-{stamp}")
            shutil.move(str(env_file), str(backup))
            log.error("Previous credentials moved to %s", backup)
    except Exception as exc:
        log.error("could not move credentials aside: %s", exc)

    log.error(
        "Node is now UNENROLLED. To bring it back: "
        "curl -fsSL %s/install.sh | INVITE='<token>' BACKEND='%s' bash",
        cfg.backend_url, cfg.backend_url,
    )
    # Exit rather than continue. systemd restarts us; with no credentials the
    # entrypoint enters the setup flow instead of polling, so we stop hammering
    # an endpoint that will never accept us again.
    raise SystemExit(0)


def _ram_reserve_mb() -> int:
    try:
        from .llm import ram_reserve_gb
        return int(ram_reserve_gb() * 1024)
    except Exception:
        return 1024


def _poll(
    cfg: Config,
    installed_models: Optional[list] = None,
    last_update_error: Optional[str] = None,
) -> Dict[str, Any]:
    """Request the next subjob. Returns the FULL response dict (so the
    caller can inspect update_now/update_target_tag alongside assignment).
    Returns {} on network error."""
    payload = {
        "node_id":       cfg.node_id,
        "process_boot_id": PROCESS_BOOT_ID,
        "status":        "idle",
        "gpu_model":     GPU_MODEL,
        "vram_free_mb":  vram_free_mb(),
        # cgroup-aware since v0.3.72: min(host MemAvailable, the unit's memory budget).
        "ram_free_mb":   _ram_free_mb(),
        # Turns on the backend's capacity gate for this node (v0.3.68+).
        "ram_reserve_mb": _ram_reserve_mb(),
        "max_chunks":    cfg.max_chunks,
        "tier":          "B",
        "agent_version": cfg.agent_version,
        "os":            platform.system(),
        "os_version":    platform.release(),
        "hardware":      _hardware_info(),
        # Hardware binding (2026-05-14 hardening). Backend compares with
        # the values stored at /nodes/register and 401s on mismatch.
        "machine_fingerprint": cfg.machine_fingerprint,
        "gpu_uuid":            cfg.gpu_uuid,
        "is_vm":               cfg.is_vm,
        # Option B Phase 1A — X25519 pubkey for end-to-end client->daemon
        # payload encryption (confidential + restricted tiers). Backend
        # stores on nodes.encryption_pubkey; Phase 1B uses it to wrap
        # confidential subjobs to this specific daemon.
        "encryption_pubkey":   cfg.encryption_pubkey,
        # Inference precision in force (see encoder.configured_precision).
        "precision":           configured_precision(),
        # What this daemon can do beyond the base protocol. The backend reserves
        # sealed-results work only to nodes that say so (E2E-V, design par.7).
        "capabilities":        ["sealed_embedding_results"],
    }
    # Stage 1.5 multimodel: same field as /register_node. Re-sent on every
    # poll so a node that hot-loads a new model is reflected by the backend
    # within one poll cycle.
    if installed_models is not None:
        payload["installed_models"] = installed_models
        _sf = _serve_file_models()
        if _sf is not None:
            payload["serve_file_models"] = _sf              # HASFILE (0.3.87): a SEPARATE claim, never inside installed_models
    # Why this machine is or is not serving generation (llm.readiness).
    # Sent every poll, like installed_models, so the dashboard can say
    # "no mirror configured" instead of leaving a switch on "installing"
    # with no way to tell the five different causes apart. Older backends
    # ignore the field.
    try:
        from .llm import readiness as _llm_readiness
        payload["llm_status"] = _llm_readiness()
    except Exception:                              # never break a poll for it
        pass
    # OTA observability: surface the last self-update failure so the backend can
    # log it + the dashboard can show why a node is stuck on an old version.
    if last_update_error:
        payload["last_update_error"] = last_update_error
    # Agent attestation: re-sent every poll so a daemon that mutates its
    # own files at runtime is detected within one cycle.
    payload["daemon_files_sha"] = _compute_daemon_files_sha()
    # Detection Layer A (2026-05-22): self-instrumentation signals.
    # Empty list = no anomalies. Non-empty = backend treats as
    # runtime_inspection_detected -> permanent eject.
    from .runtime_anomalies import collect as _collect_anomalies
    anomalies = _collect_anomalies()
    if anomalies:
        payload["runtime_anomalies"] = anomalies
        log.warning("runtime_anomalies reported to backend: %s", anomalies)

    # Detection Layer E.1 (2026-05-23): TPM 2.0 PCR snapshot. Backend
    # compares against MESHEMBED_TRUSTED_PCRS_JSON allowlist when set;
    # mismatch -> kernel_integrity_violation event -> permanent eject.
    # E.1 is unsigned (operator could lie); E.2 will add tpm2_quote.
    from .attestation import collect_tpm_state as _collect_tpm
    tpm_available, pcr_values = _collect_tpm()
    payload["tpm_available"] = tpm_available
    if pcr_values:
        payload["pcr_values"] = pcr_values

    # Phase 2 location enforcement: VPN-challenge side-channel. The
    # daemon resolves its own public-facing country via Cloudflare's
    # one.one.one.one trace endpoint (free, anycast'd everywhere) and
    # ships the value. Backend cross-checks against the country it
    # observed from cf-ipcountry / the IP geo lookup. A mismatch is a
    # VPN/proxy signal -- score drops on signal E (DNS resolver loc).
    # Cached for the daemon's lifetime since the result rarely changes;
    # `_cf_loc_cache` is module-scope.
    cf_loc = _resolve_cf_loc()
    if cf_loc:
        payload["dns_resolver_loc"] = cf_loc

    global _revoked_strikes
    try:
        resp = _post(cfg.backend_url, "/get_job", payload, cfg.api_key)
        _revoked_strikes = 0          # any success clears the count
        from . import safe_mode as _safe
        _safe.mark_healthy()          # this start reached the backend: not a crash loop
        return resp or {}
    except Exception as exc:
        # A REVOKED credential is not a transient error and must not be retried
        # forever. Every failure here used to look the same -- network blip,
        # backend restart, revoked key -- so a node whose enrollment had been
        # deliberately destroyed just logged `get_job failed` every 30s, for
        # ever, and never came back on its own.
        #
        # 401 is the backend saying the key is absent or revoked. Both are
        # deliberate admin actions, so after a few consecutive strikes we take it
        # at its word and unenroll. Counted rather than acted on immediately: a
        # backend serving errors mid-deploy must not unenroll the fleet.
        status = getattr(getattr(exc, "response", None), "status_code", None)
        if status == 401:
            _revoked_strikes += 1
            log.warning(
                "get_job rejected our credentials (401) -- strike %d/%d",
                _revoked_strikes, _REVOKED_STRIKES,
            )
            if _revoked_strikes >= _REVOKED_STRIKES:
                _self_decommission(cfg, "401 from /get_job")
        else:
            _revoked_strikes = 0      # a network error is not a rejection
            log.warning("get_job failed: %s", exc)
        return {}


_cf_loc_cache: Optional[str] = None


def _resolve_cf_loc() -> Optional[str]:
    """Hit Cloudflare's edge-trace endpoint to learn what country our
    outbound IP resolves to from CF's perspective. Cached for the
    daemon process lifetime; refreshes only on next restart.

    Returns ISO-3166 alpha-2 country code, or None on any failure
    (network down, CF down, parse error). Failure is always non-fatal
    -- the location score awards partial credit when this signal is
    absent.
    """
    global _cf_loc_cache
    if _cf_loc_cache is not None:
        return _cf_loc_cache
    try:
        resp = requests.get(
            "https://one.one.one.one/cdn-cgi/trace",
            timeout=5,
        )
        if resp.status_code != 200:
            return None
        # The trace format is a flat key=value newline list. `loc=XX`
        # is the country code Cloudflare's edge resolved.
        for line in resp.text.splitlines():
            if line.startswith("loc="):
                cc = line.split("=", 1)[1].strip().upper()
                if cc and len(cc) == 2:
                    _cf_loc_cache = cc
                    return cc
    except Exception:
        pass
    return None


def load_ms_for_report(is_llm: bool, generation_load_ms: Optional[int]) -> Optional[int]:
    """load_ms is reported for generation results only. An embedding result carries none; its load stays in the node's log."""
    return generation_load_ms if is_llm else None


def _report(cfg: Config, assignment: Dict[str, Any], embeddings: list,
            gpu_seconds: float, duration_ms: int, error: Optional[str],
            model_sha_used: Optional[str] = None,
            text_count: Optional[int] = None,
            output_tokens: Optional[int] = None,
            input_tokens: Optional[int] = None,
            confidence: Optional[float] = None,
            power: Optional[dict] = None,
            sealed_claim: Optional[dict] = None,
            load_ms: Optional[int] = None,
            received_at: Optional[float] = None) -> bool:
    # For an e2e (encrypted_payload) assignment `assignment["texts"]` is None,
    # so we can't count it here — the caller passes the decrypted count. Fall
    # back to the plaintext list for legacy callers.
    if text_count is None:
        text_count = len(assignment.get("texts") or [])
    payload = {
        "job_id":         assignment["job_id"],
        "subjob_id":      assignment["subjob_id"],
        "node_id":        cfg.node_id,
        "status":         "failed" if error else "completed",
        "chunk_index":    assignment["chunk_index"],
        "embeddings":     embeddings,
        "text_count":     text_count,
        "duration_ms":    duration_ms,
        "gpu_seconds":    gpu_seconds,
        "error":          error,
        "callback_token": assignment["callback_token"],
        # Hardware binding (see _poll). Must match what register stored
        # or the backend rejects with 401 hardware_mismatch.
        "machine_fingerprint": cfg.machine_fingerprint,
        "gpu_uuid":            cfg.gpu_uuid,
    }
    # E2E-V: the vectors went back sealed; the backend cannot count them, so the node
    # states {count, dim} in the clear -- a CLAIM the backend checks against the job.
    if sealed_claim:
        payload["sealed_count"] = int(sealed_claim["count"])
        payload["sealed_dim"] = int(sealed_claim["dim"])
    # Stage 1.6 multimodel: tell the backend which model checkpoint
    # actually produced these embeddings. The backend cross-checks with
    # the job's requested model + supported_models registry; mismatches
    # fail_permanent with penalty. Omitting the field is currently
    # accepted (env-gated), but the backend logs it as a strict-mode
    # anomaly when present.
    if model_sha_used:
        payload["model_sha_used"] = model_sha_used
    # Batch LLM inference: tokens the runtime actually generated. Billing input
    # (docs/BILLING_BASIS.md), so it is sent only when a generation produced it
    # -- an embedding report omits the field rather than sending zero, because
    # zero generated tokens is a real and different thing (an empty completion).
    if output_tokens is not None:
        payload["output_tokens"] = output_tokens
    if load_ms is not None:
        payload["load_ms"] = max(0, int(load_ms))
    # The TRUE input-token count from the runtime's tokenizer, which the
    # node has and the backend does not. The backend's ceil(chars/4) is an
    # estimate that misses the chat template entirely and is wrong by a
    # third to two thirds on real text (docs/COST_VALIDATION.md); when this
    # is present the estimate is superseded rather than billed.
    if input_tokens is not None:
        payload["input_tokens"] = input_tokens
    if confidence is not None:
        payload["confidence"] = confidence
    # Measured watts while this item ran, and the idle baseline (power.py). Only
    # when something was actually measured; the backend never sees a guess here.
    if power:
        payload["power"] = power
    headers = _headers(cfg.api_key)
    # ed25519 signature — only when there are valid embeddings (skip on error path).
    if cfg.node_privkey and not error:
        from .crypto import sign_result
        sig = sign_result(
            cfg.node_privkey,
            assignment["subjob_id"],
            assignment["callback_token"],
            embeddings,
        )
        headers["X-Node-Signature"] = sig
    # RT-1a (NG-3, auditor 2026-11-01 21:05:00Z): one POST used to be all, and a 502 while the backend is recreated
    # lost a finished answer (INC-AF3B-502). A COMPLETED report is re-sent on a connection error / timeout / 502 /
    # 503 / 504: the backend keeps the first and records nothing for a copy. A failure or a decline is sent ONCE (a
    # re-sent one would count twice); a 4xx or a 500 is an answer, never retried. The last attempt ends before the
    # item's own timeout, counted from when it was received, so a retry never races its re-dispatch.
    retry = error is None
    budget_end = None
    if received_at is not None:
        budget_end = received_at + float(assignment.get("timeout_seconds") or 0)
    for attempt, pause in enumerate(_report_pauses(budget_end is not None)):
        req_timeout = 60.0
        if budget_end is not None:
            req_timeout = min(req_timeout, budget_end - time.monotonic())
            if req_timeout < 1.0:
                log.error("report_result: no time left before the item's timeout -- not sent (attempt %d)", attempt + 1)
                return False
        try:
            resp = requests.post(
                f"{cfg.backend_url}/report_result",
                json=payload,
                headers=headers,
                timeout=req_timeout,
                allow_redirects=False,
            )
            _code = getattr(resp, "status_code", None)
            # a redirect is tried again like 502/503/504: a login page in between for a minute must not drop the work (auditor MAIN 15:54:40Z c)
            if _code in REPORT_RETRY_STATUSES or (isinstance(_code, int) and 300 <= _code < 400):
                raise _RetryableReport(f"HTTP {_code}")
            resp.raise_for_status()
            if attempt:
                log.warning("report_result: sent on attempt %d", attempt + 1)
            return True
        except (requests.ConnectionError, requests.Timeout, _RetryableReport) as exc:
            if not retry or pause is None:
                log.error("report_result failed: %s (after %d tries)", exc, attempt + 1)
                return False
            if budget_end is not None and time.monotonic() + pause + 1.0 >= budget_end:
                log.error("report_result failed: %s (no time left to retry before the item's timeout; after %d tries)",
                          exc, attempt + 1)
                return False
            # REPORT-GIVES-UP-EARLY (auditor-3 13:56:15Z): the first four tries, then every tenth, not one line per try
            if attempt < 4 or (attempt + 1) % 10 == 0:
                log.warning("report_result: %s -- retrying in %.0f s (attempt %d)", exc, pause, attempt + 1)
            time.sleep(pause)
        except Exception as exc:
            log.error("report_result failed: %s", exc)
            return False
    return False


# RT-1a: the pauses between the attempts of a completed report, and the answers worth re-sending for. Everything else
# (4xx, 500) is the backend's answer.
# REPORT-GIVES-UP-EARLY (0.3.95; auditor-3, 12-26): a report whose item has its budget (received_at plus the item's
# timeout) keeps being re-sent at REPORT_RETRY_CAP_S until the budget leaves no room for another attempt (the check in
# _report). Without a budget the old schedule stays: four attempts, about 14 s of pauses.
REPORT_RETRY_PAUSES = (2.0, 4.0, 8.0)
REPORT_RETRY_CAP_S = 8.0
REPORT_RETRY_STATUSES = frozenset({502, 503, 504})


def _report_pauses(budgeted: bool):
    """The pauses before each re-send of a completed report. Budgeted: 2, 4, 8 and then 8 again for as long as the
    caller's budget check allows (never None). Unbudgeted: 2, 4, 8, then None = no further attempt."""
    yield from REPORT_RETRY_PAUSES
    if budgeted:
        while True:
            yield REPORT_RETRY_CAP_S
    yield None


class _RetryableReport(Exception):
    pass


# ---------------------------------------------------------------------------
# OTA supply-chain hardening.
#
# `update_target_tag` arrives FROM THE BACKEND and is interpolated into the
# installer URL. Unvalidated, a crafted tag such as
#     ../../../../attacker/evil-repo/refs/heads/main
# normalises (RFC 3986 dot-segment removal, which requests performs) into
#     https://raw.githubusercontent.com/attacker/evil-repo/refs/heads/main/install.sh
# which the daemon then EXECUTES. That turns a backend compromise — or a single
# compromised admin account, since the tag is set when an admin clicks "Update"
# — into remote code execution across the whole fleet.
#
# Both guards below deliberately live on the NODE: a compromised backend cannot
# relax a check it doesn't control.
# ---------------------------------------------------------------------------
_INSTALLER_TAG_RE = re.compile(r"^v\d+\.\d+\.\d+$")


def _validate_installer_tag(tag: str) -> str:
    """Allowlist the tag shape (vMAJOR.MINOR.PATCH). Raises on anything else —
    path traversal, absolute URLs, branch names, shell metacharacters."""
    tag = (tag or "").strip()
    if not _INSTALLER_TAG_RE.match(tag):
        raise RuntimeError(
            f"unsafe_installer_tag:{tag[:64]!r}: expected vMAJOR.MINOR.PATCH"
        )
    return tag


_VERSION_RE = re.compile(r"^(\d+)\.(\d+)(?:\.(\d+))?(.*)$")     # a missing patch counts as 0, as before


def _version_tuple(v: str) -> tuple:
    """'v0.3.41' / '0.3.41+local' -> (0, 3, 41, 1); a PRE-release ('0.3.78rc1', 'v0.3.78-rc1', '0.3.78a1', '.dev')
    -> (0, 3, 78, 0), so it sorts BELOW its final (auditor 2026-10-23 18:39Z RC-2: a node on 0.3.78rc1 must upgrade
    to 0.3.78; the old digit-only parse read '78rc1' as 781). Unparseable -> (0, 0, 0, 0)."""
    core = (v or "").strip().lstrip("vV").split("+")[0]
    m = _VERSION_RE.match(core)
    if not m:
        return (0, 0, 0, 0)
    rest = m.group(4)
    final = 1 if (rest == "" or rest.startswith(".post")) else 0
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0), final)


def _reject_downgrade(target_tag: str) -> None:
    """Refuse to move the daemon BACKWARDS. A compromised backend could
    otherwise pin the fleet to an old tag with known vulnerabilities — a
    downgrade attack that needs no code injection at all. Operators can still
    roll back deliberately with MESHEMBED_ALLOW_DOWNGRADE=1."""
    if os.environ.get("MESHEMBED_ALLOW_DOWNGRADE", "0") == "1":
        return
    try:
        from . import __version__ as _current
    except Exception:  # pragma: no cover - version lookup must never block
        return
    cur, tgt = _version_tuple(_current), _version_tuple(target_tag)
    if cur[:3] == (0, 0, 0):  # unknown running version ("0.0.0+unknown" or unparseable) -> nothing to compare
        return
    if tgt < cur:
        raise RuntimeError(
            f"downgrade_refused: running {_current}, backend asked for "
            f"{target_tag} (set MESHEMBED_ALLOW_DOWNGRADE=1 to override)"
        )


# The operator's inference switch, as last told by the backend on a poll:
# None = never decided in the dashboard (MESHEMBED_ENABLE_LLM in our own
# environment governs, as before), True = serve, False = do not advertise
# generation models even if the runtime is installed.
_LLM_ENABLED_BY_BACKEND: Optional[bool] = None


_MIRROR_ADOPTED: Optional[str] = None


def _schedule_warm(pinned: Optional[list]) -> None:
    """Start a warm pass on its own thread (an artifact is gigabytes)."""
    threading.Thread(
        target=_llm_warm, args=(list(pinned or []) or None,),
        name="meshembed-llm-warm-mirror", daemon=True,
    ).start()


def _adopt_mirror(url, pinned: Optional[list] = None) -> bool:
    """Apply a platform-pushed mirror to this process and persist it.

    Returns True when the effective mirror changed -- and on a change,
    schedules a warm pass. Warming otherwise runs only on the first get_job reply and when the
    pinned set changes (BP-N2: no boot pass), so a mirror arriving mid-life would enable a fetch
    that nothing then performs: the node would report `no_mirror` cleared and
    still hold no weights until a restart (found in sandbox, 2026-09-16).

    Never raises: a bad value from the backend is logged and ignored, and the
    node keeps whatever it had -- a diagnostic setting must not cost a node
    its work.
    """
    global _MIRROR_ADOPTED
    if not isinstance(url, str):
        return False
    url = url.strip().rstrip("/")
    if not url:
        return False
    if not (url.startswith("http://") or url.startswith("https://")):
        log.warning("ignoring platform mirror with unexpected scheme: %r", url[:80])
        return False
    try:
        from . import llm as _llm
        if _llm.MIRROR == url:
            _MIRROR_ADOPTED = url
            return False
        _llm.MIRROR = url
        os.environ["MESHEMBED_GGUF_MIRROR"] = url
        _persist_env_flag("MESHEMBED_GGUF_MIRROR", url)
        _MIRROR_ADOPTED = url
        log.warning("model mirror set by the platform: %s -- fetching what fits", url)
        _llm.reset_fetch_backoff()                 # WF-C3: a new mirror is a new chance for every model
        try:
            _schedule_warm(pinned)
        except Exception as exc:                   # the setting still took
            log.warning("warm pass after mirror change not started: %s", exc)
        return True
    except Exception as exc:
        log.warning("could not adopt platform mirror %r: %s", url[:80], exc)
        return False


def _persist_env_flag(key: str, value: str) -> None:
    """Write KEY=value into ~/.meshembed/.env (create or replace the line), so
    a decision taken through the dashboard survives a reinstall by hand and
    the next OTA. Best-effort: a node whose home is read-only still gets the
    runtime this time round."""
    import pathlib as _pl
    try:
        env_file = _pl.Path.home() / ".meshembed" / ".env"
        env_file.parent.mkdir(parents=True, exist_ok=True)
        lines = env_file.read_text(encoding="utf-8-sig").splitlines() if env_file.exists() else []
        kept = [l for l in lines if not l.strip().startswith(f"{key}=")]
        kept.append(f"{key}={value}")
        env_file.write_text("\n".join(kept) + "\n", encoding="utf-8")
    except Exception as exc:                        # pragma: no cover - defensive
        log.warning("could not persist %s in ~/.meshembed/.env: %s", key, exc)


# The tag handed to the root updater and not yet resolved (primary worker only).
_DELEGATED: Dict[str, Optional[str]] = {"tag": None}
UPDATER_PATH_UNIT = "/etc/systemd/system/meshembed-node-update.path"
UPDATER_RESULT = "/var/lib/meshembed-node-updater/last-result"


def _hardened_with_updater() -> bool:
    """True on a hardened root install that has the privilege-separated updater:
    the daemon cannot write its own environment, and the root unit is there."""
    import sys as _sys_h
    return (os.name == "posix" and not os.access(_sys_h.prefix, os.W_OK)
            and os.path.exists(UPDATER_PATH_UNIT))


def _request_privileged_update(tag: str, runtime: bool = False) -> None:
    """Write ONLY the (already validated) tag to the request file: 0600, atomic. With
    runtime=True (the owner's Inference opt-in, INF-HARD C1) one more fixed line,
    "runtime=1", and nothing else; an ordinary request stays the tag alone, byte for
    byte. The updater that reads it is the same package's module in the same root-owned
    venv, so it understands the line (the version gate of the design is structural)."""
    import tempfile as _tf
    d = os.path.join(os.path.expanduser("~"), ".meshembed")
    os.makedirs(d, mode=0o700, exist_ok=True)
    # 0.3.87 U4 (PATH-TRIGGER): the root updater CONSUMES the request by unlink and its .path unit is level-triggered (PathExists=); the
    # name is only ever created when ABSENT, never replaced while a request is pending (the updater's read-then-unlink could remove a
    # brand-new one). A pending, non-empty, recent request = the updater has not taken it yet: the caller retries after its backoff. An EMPTY
    # leftover (the old truncate protocol) or one older than 10 minutes (an updater that never ran: an old .path unit) is replaced as before.
    _target = os.path.join(d, "update-request")
    try:
        _st = os.lstat(_target)
    except FileNotFoundError:
        _st = None
    if _st is not None and _st.st_size > 0 and time.time() - _st.st_mtime < 600:
        raise RuntimeError("update_request_pending")
    fd, tmp = _tf.mkstemp(prefix=".update-request.", dir=d)
    try:
        os.write(fd, (tag + "\n" + ("runtime=1\n" if runtime is True else "")).encode("ascii"))
    finally:
        os.close(fd)
    os.chmod(tmp, 0o600)
    os.replace(tmp, os.path.join(d, "update-request"))
    log.warning("Update to %s requested from the root updater (hardened install).", tag)


def _delegated_update_error(tag: str) -> Optional[str]:
    """The root updater's refusal/failure for `tag`, as a last_update_error string,
    or None while it is pending or succeeded (codes only)."""
    try:
        with open(UPDATER_RESULT, encoding="utf-8") as fh:
            res = json.loads(fh.read())
    except Exception:
        return None
    if res.get("tag") != tag or res.get("result") == "ok":
        return None
    return f"{tag}: updater_{res.get('result')}:{res.get('code')}"


def _perform_self_update(target_tag: str, *, enable_llm: bool = False, reexec: bool = True) -> None:
    """Download the platform installer for `target_tag` from the public
    daemon repo and exec it. The installer runs `pip install --upgrade`
    on the active venv; when it finishes, we sys.exit(0) so the
    supervisor (systemd / launchd) restarts us with the new code.

    Supports Linux and macOS. On Windows we just log -- PowerShell
    installer auto-exec via the daemon is intentionally deferred
    (operators on Windows re-run install.ps1 manually for now).

    Raises on download / exec failures so the caller can log and
    fall back to "try again next poll".
    """
    import os as _os
    import platform as _pf
    import subprocess as _sp
    import sys as _sys
    import tempfile

    # An MSI-managed install (packaging/msi, MESHEMBED_MANAGED=msi) is updated by
    # IT with a new MSI, never by a script: install.ps1 would register the
    # per-user task "MeshEmbed Node" and leave a second node runtime on the
    # machine. The caller reports the reason to the backend (last_update_error).
    if _os.environ.get("MESHEMBED_MANAGED", "").strip().lower() == "msi":
        raise RuntimeError("managed_install: update with the MSI")

    # Supply-chain guards BEFORE the tag ever reaches a URL or a shell.
    target_tag = _validate_installer_tag(target_tag)
    _reject_downgrade(target_tag)
    # Hardened install (PART75): this process cannot write its own venv. Ask the
    # root updater instead (docs/DESIGN_NODE_PRIVSEP_UPDATER.md) and keep running;
    # the signed installer it runs restarts this unit when the update lands.
    if _hardened_with_updater():
        # INF-HARD C1: the opt-in travels as one validated boolean; the root side re-checks the CPU, the signature
        # and the runtime's hash pins itself
        _request_privileged_update(target_tag, runtime=bool(enable_llm))
        return "delegated"

    repo = _os.environ.get(
        "MESHEMBED_INSTALLER_REPO", "Clusterhive-io/meshembed-node-agent",
    )
    system = _pf.system()
    if system == "Linux":
        script_name = "install.sh"
        interp = ["bash"]
        suffix = ".sh"
    elif system == "Darwin":
        script_name = "install-mac.sh"
        interp = ["bash"]
        suffix = ".sh"
    elif system == "Windows":
        # PowerShell installer; install.ps1's idempotency detects the
        # existing Task Scheduler entry + .env and runs in upgrade mode.
        script_name = "install.ps1"
        interp = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File"]
        suffix = ".ps1"
    else:
        raise RuntimeError(f"unsupported_os:{system}")

    url = f"https://raw.githubusercontent.com/{repo}/refs/tags/{target_tag}/{script_name}"
    log.info("Downloading installer: %s", url)
    fd, path = tempfile.mkstemp(prefix="meshembed-update-", suffix=suffix)
    try:
        # Use requests (bundles certifi) rather than urllib.request, because
        # python.org's macOS installer ships without a usable system CA
        # store -- urlopen() fails with SSL: CERTIFICATE_VERIFY_FAILED on
        # `raw.githubusercontent.com`, which is the entire auto-update path.
        # `requests` is already a hard dependency, so this swap is free.
        import requests as _requests
        resp = _requests.get(url, timeout=60)
        resp.raise_for_status()
        data = resp.content
        if not data or len(data) < 100:
            raise RuntimeError(
                f"installer_too_small: {len(data)} bytes (url={url})"
            )

        # Supply-chain: prove this installer is the artifact WE published before
        # executing it. TLS only proves we reached GitHub — it says nothing
        # about WHAT is at that tag, and git tags are mutable, so anyone with
        # write access to the release repo could swap the contents under us.
        # Signature verification is mandatory: an unsigned or badly-signed
        # installer is never executed. Set MESHEMBED_ALLOW_UNSIGNED_INSTALLER=1
        # ONLY to recover a fleet stuck on a pre-signing release.
        from .release_verify import SIG_SUFFIX, verify_blob
        if _os.environ.get("MESHEMBED_ALLOW_UNSIGNED_INSTALLER", "0") == "1":
            log.warning(
                "installer signature check DISABLED by "
                "MESHEMBED_ALLOW_UNSIGNED_INSTALLER=1 — running unverified code"
            )
        else:
            sig_url = url + SIG_SUFFIX
            try:
                sig_resp = _requests.get(sig_url, timeout=30)
                sig_resp.raise_for_status()
                sig_line = sig_resp.text
            except Exception as exc:
                raise RuntimeError(
                    f"installer_signature_unavailable: {sig_url} ({exc}) — "
                    "refusing to execute an unsigned installer"
                )
            kid = verify_blob(data, sig_line)   # raises on any mismatch
            log.info("Installer signature OK (key_id=%s)", kid)

        _os.write(fd, data)
        _os.close(fd)
        # chmod is a no-op on Windows; only meaningful for shell scripts.
        if system != "Windows":
            _os.chmod(path, 0o755)
        # Pin the target tag for the installer's pip install step too.
        env = dict(_os.environ)
        # The installer installs into, and verifies with, the interpreter that runs THIS
        # daemon -- not whichever python it would otherwise pick (auditor 2026-10-04).
        env["MESHEMBED_DAEMON_PYTHON"] = _sys.executable
        env["MESHEMBED_PACKAGE_URL"] = (
            f"https://github.com/{repo}/archive/refs/tags/{target_tag}.tar.gz"
        )
        # Pin the tag the installer's post-install GUARD compares against too.
        # Without this it fell back to install.sh's hardcoded RELEASE_TAG
        # default, which lags every release: the package installed correctly as
        # <target>, the guard expected the stale default, they mismatched, and
        # the installer aborted AFTER a successful install and refused to
        # restart. Net effect: every OTA since v0.3.41 failed with
        # "the upgrade did not land in the daemon's interpreter" even though it
        # had landed. Same value the package URL is built from, so they can
        # never disagree again.
        env["MESHEMBED_RELEASE_TAG"] = target_tag
        if enable_llm:
            # The operator flipped the inference switch in the dashboard. The
            # runtime still only ever arrives through THIS signed installer
            # (docs/LLM_BATCH_PHASE1.md: a wheel is executable code); the
            # switch just supplies the flag the installer already honours,
            # and persists it so a later reinstall keeps the decision.
            env["MESHEMBED_ENABLE_LLM"] = "1"
            _persist_env_flag("MESHEMBED_ENABLE_LLM", "1")
        # The daemon runs under systemd with a MINIMAL PATH (no ~/.local/bin),
        # but the installer needs `uv` -- which lives in ~/.local/bin or
        # ~/.cargo/bin on most nodes. Without this the installer's `command -v
        # uv` misses, and if the astral.sh re-install is flaky the whole update
        # silently fails. Prepend the usual tool locations so install.sh finds
        # uv directly. (Root of the chronic "updates don't flow" issue.)
        home = _os.path.expanduser("~")
        env["PATH"] = ":".join([
            f"{home}/.local/bin", f"{home}/.cargo/bin", "/usr/local/bin",
            env.get("PATH", "/usr/bin:/bin"),
        ])
        log.info("Executing installer (script=%s tag=%s)", script_name, target_tag)
        # Capture output so a failure is diagnosable (logged to the node journal
        # AND reported to the backend on the next poll) instead of vanishing.
        # Windows: no console window for the installer. A window the user can
        # close mid-update kills the update (N-135493 died to a closed console,
        # 0xC000013A, 2026-10-10). 0x08000000 = CREATE_NO_WINDOW; 0 elsewhere.
        # RC-d (2026-10-30): decoded as UTF-8 with replacement, never the Windows code page: the installer's output
        # (pip's progress bar included) must not raise UnicodeDecodeError AFTER the install; it only feeds the log tail.
        result = _sp.run(
            interp + [path], env=env, check=False,
            capture_output=True, encoding="utf-8", errors="replace", timeout=900,
            creationflags=(0x08000000 if os.name == "nt" else 0),
        )
        out_tail = ((result.stdout or "") + "\n" + (result.stderr or ""))[-2000:]
        want = target_tag.lstrip("v")

        def _installed_version() -> str:
            try:
                return _sp.run(
                    [_sys.executable, "-c",
                     "import importlib.metadata as m;print(m.version('meshembed-node'))"],
                    capture_output=True, text=True, timeout=30,
                ).stdout.strip()
            except Exception:
                return ""

        if result.returncode != 0:
            # Killed by a signal AFTER the package landed is not a failure: on a
            # systemd node an older installer restarted the service at the end of
            # its upgrade path, and the stop SIGTERMed the installer itself
            # (186, v0.3.70 rollout, 2026-10-04: "installer_exit_-15" while 0.3.70
            # was installed). Report it as applied only when the target version
            # is really on disk; anything else stays a failure.
            if result.returncode < 0 and want and _installed_version() == want:
                log.warning("Installer stopped by signal %s after installing %s -- "
                            "treating the update as applied", -result.returncode, want)
            else:
                log.error("Installer FAILED rc=%s. Output tail:\n%s",
                          result.returncode, out_tail)
                raise RuntimeError(
                    f"installer_exit_{result.returncode}: {out_tail[-400:]}"
                )
        else:
            log.info("Installer finished rc=0. Output tail:\n%s", out_tail)
        # Confirm the on-disk package actually upgraded before we re-exec into
        # it -- a silent no-op (e.g. pip installed into the wrong venv) would
        # otherwise just loop us back onto the old code every cycle.
        ver = _installed_version()
        if ver and want and ver != want:
            raise RuntimeError(
                f"version_unchanged_after_install: got {ver} want {want}"
            )
        try:
            _os.unlink(path)
        except Exception:
            pass
        if not reexec:
            # `meshembed-node maintenance llm-enable`: the same signed, verified
            # installer, but this process is a CLI, not the daemon -- re-exec'ing
            # it would run the maintenance command again.
            return "installed"
        # Re-exec the daemon IN PLACE with the freshly-installed code. This does
        # NOT depend on systemd/launchd restarting us -- the old path
        # (sys.exit(0) + Restart=on-failure) silently left non-root daemons that
        # couldn't `systemctl restart` themselves DOWN. os.execv replaces the
        # process image (same PID), so it works root/non-root, systemd or not.
        # Windows: keep the clean exit (os.execv semantics differ; the Task
        # Scheduler entry / manual restart applies the new code).
        if system == "Windows":
            # Exit NON-zero so the scheduled task's restart-on-failure
            # (RestartCount 999 / RestartInterval 1m) relaunches us on the new
            # code. A clean exit(0) reads as "task completed" -> no restart. This
            # keeps Windows self-update fully NON-admin: the upgrade installer
            # skips re-registering the task (the only step that needed elevation).
            log.info("Installer succeeded -- exiting non-zero so the task restarts us on the new code")
            _sys.exit(3)
        log.warning("Self-update applied (version=%s). Re-executing daemon in place.",
                    ver or "?")
        _os.execv(_sys.executable, [_sys.executable, "-m", "meshembed_node", "run"])
    finally:
        try:
            _os.unlink(path)
        except Exception:
            pass


def _attempt_signed_quote(cfg: Config) -> None:
    """Detection Layer E.2: ask backend for a nonce, call tpm2_quote,
    POST the bundle. All best-effort -- failures are logged at DEBUG
    so they don't spam the operator's syslog when there's no TPM."""
    from .tpm_quote import quote as _tpm_quote
    # 1. Get a fresh nonce.
    try:
        resp = _post(
            cfg.backend_url, "/attestation/challenge",
            {"node_id": cfg.node_id}, cfg.api_key,
        )
    except Exception as exc:
        log.debug("attestation_challenge.failed: %s", exc)
        return
    if not resp or "nonce" not in resp:
        return
    nonce_hex = resp["nonce"]
    # 2. Run tpm2_quote locally.
    bundle = _tpm_quote(nonce_hex)
    if bundle is None:
        log.debug("tpm2_quote unavailable -- staying at E.1 unsigned")
        return
    quote_msg_b64, quote_sig_b64, ek_pub_b64 = bundle
    # 3. Report the bundle WITH the E.1 PCR snapshot, so the backend can bind the
    # reported PCRs to the pcrDigest the TPM signed (E.2b). Boot PCRs are stable
    # at runtime, so re-reading them matches what tpm2_quote signed; if they ever
    # diverge the backend records pcr_unbound (observe-only, never fatal).
    try:
        from .attestation import collect_tpm_state as _cts
        _avail, _pcrs = _cts()
    except Exception:
        _pcrs = {}
    try:
        _post(
            cfg.backend_url, "/attestation/quote",
            {
                "node_id": cfg.node_id,
                "nonce": nonce_hex,
                "quote_msg": quote_msg_b64,
                "quote_sig": quote_sig_b64,
                "ek_pub": ek_pub_b64,
                "pcr_values": _pcrs,
            },
            cfg.api_key,
        )
        log.info("signed_quote_reported nonce=%s...", nonce_hex[:16])
    except Exception as exc:
        log.debug("attestation_quote.post_failed: %s", exc)


def _echo_landmark(host: str, port: int, node_id: str, nonce: str, timeout: float = 8.0) -> None:
    """Connect OUT to one landmark and echo its PINGs so it can measure our
    min-RTT. We report nothing ourselves — the landmark does (it's the
    trusted measurer). Bypasses Cloudflare by design (direct TCP)."""
    import socket as _socket
    with _socket.create_connection((host, port), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall((json.dumps({"node_id": node_id, "nonce": nonce}) + "\n").encode("utf-8"))
        buf = b""
        while True:
            chunk = s.recv(256)
            if not chunk:
                return
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                txt = line.decode("utf-8", "ignore").strip()
                if txt.startswith("PING"):
                    parts = txt.split()
                    idx = parts[1] if len(parts) > 1 else "0"
                    s.sendall(f"PONG {idx}\n".encode("utf-8"))
                elif txt.startswith("BYE"):
                    return


def _attempt_location_probe(cfg: Config) -> None:
    """Latency-triangulation probe (docs/NODE_LOCATION_ENFORCEMENT.md).

    Ask the backend for a probe plan; for each EU landmark, connect out and
    echo PINGs so the landmark can measure (and report) our min-RTT. All
    best-effort — failures stay at DEBUG so a node behind a strict egress
    firewall doesn't spam syslog."""
    try:
        plan = _post(
            cfg.backend_url, "/location/probe-plan",
            {"node_id": cfg.node_id}, cfg.api_key,
        )
    except Exception as exc:
        log.debug("location_probe_plan.failed: %s", exc)
        return
    if not plan or not plan.get("due"):
        return
    nonce = plan.get("nonce")
    landmarks = plan.get("landmarks") or []
    if not nonce or not landmarks:
        return
    for lm in landmarks:
        try:
            _echo_landmark(lm["host"], int(lm["port"]), cfg.node_id, nonce)
        except Exception as exc:
            log.debug("landmark_echo.failed id=%s: %s", lm.get("id"), exc)


def _worker_count(cfg: Config) -> int:
    """How many concurrent poll->encode->report workers to run.

    Defaults to 1 — byte-for-byte the previous behaviour. Concurrency is opt-in
    because it changes how much work a node holds at once: the backend hands out
    up to max_chunks subjobs, but a single synchronous worker only ever processes
    ONE, so any extras would sit idle until they timed out. Raising workers is
    what makes a max_chunks above 1 meaningful.
    """
    raw = (os.environ.get("MESHEMBED_WORKERS", "") or "").strip()
    if not raw:
        return 1
    try:
        n = int(raw)
    except ValueError:
        log.warning("worker.bad_worker_count %r — using 1", raw)
        return 1
    if n < 1:
        log.warning("worker.bad_worker_count %r — must be >= 1; using 1", raw)
        return 1
    return min(n, 16)  # sanity cap; past this the accelerator, not threads, is the limit


# One runner per process, shared by every worker thread. A GGUF is gigabytes;
# one per worker would swap a workstation. The runner's own lock serialises
# generation, which matches the loop: a worker holds one subjob at a time.
_LLM_RUNNER = None

# Drawn once per PROCESS and sent on every poll. When the backend sees it
# change, this daemon restarted (crash, restart, self-update) and holds no work,
# so whatever was still assigned to the node is released at once rather than
# at 2 x timeout by the reaper (sandbox test 2026-09-26: a batch took ~9x
# longer waiting for one orphaned item).
PROCESS_BOOT_ID = uuid.uuid4().hex


# The error text a failed item reports (and logs) must never carry customer text (auditor 2026-10-21 18:38Z, the
# fleet half of patch 0004): a library exception's message can quote a customer json_schema (llama-cpp-python's
# schema converter), a template or the input. Only OUR closed codes pass; anything else is reduced to its type.
# OUR code heads (auditor 20:37Z nit: an explicit list, not a shape -- a library RuntimeError("x:CustomerWord") must
# not pass). Keep in step with backend/app/result_error.CODES.
_OUR_CODES = ("runtime_unavailable", "model_unavailable", "json_object_unsupported_by_runtime",
              "chat_template_runtime_unsafe", "chat_template_missing", "chat_template_error", "labels_empty",
              "llm_item_missing_or_malformed", "model_load_failed", "model_not_in_catalog", "reply_to_malformed",
              "reply_to_on_plaintext_item", "split_engine_bad_item",
              # SEALED-MISMATCH (0.3.95): the server's CODES must carry these too (backend/app/result_error.py, the server half)
              "reply_to_missing", "reply_to_on_unsealed_job")
_SUFFIX_RE = re.compile(r"^[A-Za-z0-9._/-]{1,128}$")      # model ids / version tags our codes carry
_BARE_ONLY = ("chat_template_error",)          # its suffix is the template's own text: never forwarded


def _safe_error(exc: BaseException) -> str:
    msg = str(exc)
    # memory exhaustion keeps a closed signal: the backend reduces the node's concurrency on "oom" (store.py, Sprint 4
    # Option C); the markers are the encoder's own (_is_cuda_oom) plus llama.cpp's "out of memory"
    if any(m in msg for m in ("CUDA out of memory", "CUBLAS_STATUS_NOT_INITIALIZED", "CUBLAS_STATUS_ALLOC_FAILED",
                              "CUDA error: out of memory")) or "out of memory" in msg.lower():
        return "oom"
    if type(exc) is RuntimeError:                       # our raises are plain RuntimeError; library subclasses are not
        head, sep, tail = msg.partition(":")
        if head in _OUR_CODES:
            if head in _BARE_ONLY or not sep:
                return head
            return msg if _SUFFIX_RE.fullmatch(tail) else head
    return type(exc).__name__


class _Declined(Exception):
    """This node cannot take the item right now; it goes back to the queue."""


_GATE_BUSY_ROUNDS = 0          # SPLIT-RECLAIM: gated rounds in a row that read 'busy' (the owner's share waits for three)


def _wire_owner_memory(encoder, serve_duty, get_runner) -> None:
    """OWNER-MEM: binds the owner-memory duty to what it acts on (the embedding encoder, the batch runner, the serve duty)
    and sets the two room gates: while an act lasts, no embedding model and no batch model that is not resident is
    loaded or offered. Called once by run(), after the serve duty exists (None when the duty stays off)."""
    from . import owner_memory_duty as omd
    from . import encoder as encmod
    from . import llm as llmmod
    omd.bind(encoder)
    omd.bind_llm(get_runner)
    omd.bind_duty(serve_duty)
    encmod.set_owner_room_gate(lambda name=None: omd.room_allowed())   # before the room switch, so it holds with the switch at 0
    llmmod.set_owner_room_gate(lambda: omd.room_allowed())


def _llm_runner():
    global _LLM_RUNNER
    if _LLM_RUNNER is None:
        from .llm import LlamaRunner
        _LLM_RUNNER = LlamaRunner()
    return _LLM_RUNNER


def _seal_completion(text: str, reply_to: Optional[str],
                     assignment: Dict[str, Any]) -> list:
    """What goes back for a generation: the text, or -- when the item arrived
    sealed and named a reply key -- the text sealed to that key, as the
    one-element list the result column already holds (docs/LLM_SEALED_RESULTS_PHASE1C.md).

    The reply key is honoured ONLY on an item that itself came sealed. A
    plaintext item asking for a sealed answer would let the platform's
    checks (canary, twin, static) be dodged for that item; the backend
    refuses it too, so this is belt and braces rather than the only guard.
    """
    if not reply_to:
        return [text]
    if not assignment.get("encrypted_payload"):
        raise RuntimeError("reply_to_on_plaintext_item")
    if not isinstance(reply_to, str) or len(reply_to) != 64:
        raise RuntimeError("reply_to_malformed")
    try:
        bytes.fromhex(reply_to)
    except ValueError:
        raise RuntimeError("reply_to_malformed")
    from .crypto import encrypt_multi
    return [encrypt_multi([reply_to], [text])]


def _seal_vectors(vectors: list, reply_to: Optional[str],
                  assignment: Dict[str, Any]) -> tuple:
    """E2E-V: the vectors of a sealed embedding item that named a reply key go back
    SEALED to that key (docs/DESIGN_E2E_V_SEALED_EMBEDDING_RESULTS.md), as the
    one-element list the result column holds, plus the clear {count, dim} claim the
    backend checks against the job. Same rules as _seal_completion: only for an item
    that itself came sealed, and a malformed key fails the item."""
    if not assignment.get("encrypted_payload"):
        raise RuntimeError("reply_to_on_plaintext_item")
    if not isinstance(reply_to, str) or len(reply_to) != 64:
        raise RuntimeError("reply_to_malformed")
    try:
        bytes.fromhex(reply_to)
    except ValueError:
        raise RuntimeError("reply_to_malformed")
    from .crypto import encrypt_multi_object, pack_vectors, pad_object
    packed = pack_vectors(vectors)
    envelope = encrypt_multi_object([reply_to], pad_object(packed))
    return [envelope], {"count": packed["count"], "dim": packed["dim"]}


def _llm_item(assignment: Dict[str, Any], cfg: Config) -> Dict[str, Any]:
    """The item to generate from: plaintext from the assignment, or opened from
    a sealed envelope with this node's X25519 key.

    A sealed item is `{"item": {...}}` inside the same v2 envelope the
    embedding path uses (crypto.decrypt_envelope_object). Decrypt failure fails
    the subjob -- there is no plaintext to fall back to and there must not be:
    a completion generated from a guessed prompt would be returned as if it
    were the customer's, which is worse than no result.
    """
    enc = assignment.get("encrypted_payload")
    if enc:
        from .crypto import decrypt_envelope_object
        return decrypt_envelope_object(cfg.encryption_privkey, enc)
    item = assignment.get("item")
    if isinstance(item, dict) and (item.get("messages") or item.get("prompt")):
        return item
    raise RuntimeError("llm_item_missing_or_malformed")


def _embedding_only(models: list) -> list:
    """The pinned list minus generation models, order preserved.

    If the catalogue cannot be read, the whole list is returned -- today's
    behaviour -- because silently unpinning every embedding model would be a
    worse failure than advertising a generation id the backend now refuses
    anyway (it requires the catalogue sha for generation claims).
    """
    try:
        from .llm import load_catalog
        # SERVE-ONLY ids are generation models too (the 30B: never advertised, staged only by the serve duty). The
        # default load_catalog() leaves them out, so they reached the encoder, which fetched them from Hugging Face as
        # sentence-transformers models (asus1 2026-11-08: "encoder.predownload_failed ... qwen3-30b-a3b-q4 ... 401").
        llm_ids = set(load_catalog(include_serve_only=True))
    except Exception:
        return list(models)
    return [m for m in models if m not in llm_ids]


_WARM_LOCK = threading.Lock()


def _llm_warm(pinned: Optional[list] = None) -> None:
    """Fetch catalogue models this machine could serve but does not have yet.

    Runs on a background thread: an artifact is hundreds of megabytes to
    gigabytes, and blocking the poll loop on it would take the node out of
    service to prepare for work it cannot yet be given.

    Without this the node is deadlocked -- it advertises only what is on disk,
    is only routed work for what it advertises, and only downloads while
    serving that work. Nothing would ever arrive.
    """
    # Single-flight: a warm pass already running covers this one (triggers from
    # pins, mirror changes and the timer can fire together; node 23711, 2026-09-27).
    # WF-2: a pass that finds one running is not LOST any more: it leaves its list in _WARM_RERUN and the running
    # pass runs once more with it at its end (it used to be dropped, F-4).
    global _WARM_RERUN
    while True:
        if not _WARM_LOCK.acquire(blocking=False):
            _WARM_RERUN = (list(pinned) if pinned else None,)
            log.debug("llm: warm pass already running -- it runs once more with this list at its end")
            return
        try:
            from .llm import warm_models
            _WARM_RERUN = None
            got = warm_models(pinned)
            if got:
                log.info("llm: fetched %s -- advertised from the next poll", ", ".join(got))
        except Exception as exc:                   # never let warming break the loop
            log.debug("llm: warm pass skipped (%s)", exc)
        finally:
            _WARM_LOCK.release()
        # Checked AFTER the release, so a request that arrived at any point of this pass is served; if another thread
        # takes the lock first, it runs that request itself (the flag is left for whoever holds the lock).
        req = _WARM_RERUN
        if req is None:
            return
        pinned = req[0]


_WARM_RERUN: Optional[tuple] = None
WARM_INTERVAL_S = float(os.environ.get("MESHEMBED_WARM_INTERVAL_S", "1800") or 1800)   # WF-2: 30 min
WARM_JITTER_S = 300.0


def _warm_timer_loop() -> None:
    """WF-2: a warm pass every ~30 min (+/- 5 min), so a node that could not fetch a ticked model at one moment
    (busy, on battery, a failed download) fetches it later without a restart or a tick change. Only once the owner's
    ticks are known (BP-N1); single-flight through _llm_warm; the fetch gate and backoff live in warm_models."""
    import random
    while True:
        if _sleep_or_drain(max(60.0, WARM_INTERVAL_S + random.uniform(-WARM_JITTER_S, WARM_JITTER_S))):
            return
        try:
            from . import llm as _l
            if _l._PINS_PENDING:
                continue
            _llm_warm(sorted(_l._PINNED) if _l._PINNED else None)
        except Exception as exc:                   # never let the timer die
            log.debug("llm: timed warm pass not started: %s", type(exc).__name__)


def _llm_installed(cfg: Config) -> list:
    """LLM models this node can serve, appended to the embedding list.

    Same entry shape, one list: the backend routes on a single SQL predicate
    over `installed_models` and must not need to know which runtime an entry
    came from. Never raises -- a node with no LLM runtime simply adds nothing.
    """
    if _LLM_ENABLED_BY_BACKEND is False:
        # The operator switched inference off in the dashboard: stop
        # advertising, keep the runtime (nothing is uninstalled remotely).
        return []
    try:
        from .llm import installed_llm_models
        return installed_llm_models()
    except Exception as exc:                       # pragma: no cover - defensive
        log.debug("llm: not advertising any models (%s)", exc)
        return []


def _serve_file_models() -> Optional[list]:
    """HASFILE (0.3.87, auditor GO 2026-11-20 H1-H6): the serve_only models whose verified bytes this node holds at the launcher's path.
    A claim beside installed_models (F-1 keeps serve_only models out of that list). [] is sent on Linux so a file that went away clears the old claim;
    None (Windows, error) = key not sent. Never raises."""
    # F2 (auditor 16:30:38Z): NOT gated on _LLM_ENABLED_BY_BACKEND. That switch stops advertising for BATCH inference; split serve is a
    # separate duty, and the claim is a fact about the disk (the backend's own policy decides what it is worth). With the gate, an operator
    # who switched batch inference off would leave an OLD claim standing (an absent key leaves it) or never report the coordinator's file.
    try:
        from .llm import serve_files
        return None if os.name == "nt" else serve_files()
    except Exception as exc:                       # pragma: no cover - defensive
        log.debug("llm: no serve file report (%s)", exc)
        return None


def _power_begin():
    """Never let power measurement cost an item: any failure means 'not measured'."""
    from . import safe_mode as _safe
    if _safe.active():
        return None
    try:
        from .power import meter
        return meter().begin()
    except Exception:
        return None


def _power_end(token):
    try:
        from .power import meter
        return meter().end(token)
    except Exception:
        return None


def _power_idle_loop() -> None:
    """Keep the idle baseline fresh: sample only while no worker holds work, and
    throw the sample away if work arrived during it (a polluted baseline would
    understate the marginal draw)."""
    from . import safe_mode as _safe
    if _safe.active():
        return
    try:
        from .power import IDLE_SAMPLE_S, meter
        m = meter()
    except Exception:
        return
    if not m.available:
        log.info("power: no readable RAPL counter or NVIDIA GPU -- cost stays estimated")
        return
    log.info("power: measuring via %s", m.source())
    while not _DRAIN.is_set():
        if m.idle_is_stale() and not any(_HELD.values()):
            before = (m.cpu_idle_w, m.gpu_idle_w, m.idle_at)
            try:
                m.sample_idle(IDLE_SAMPLE_S)
            except Exception as exc:
                log.debug("power: idle sample failed (%s)", exc)
            if any(_HELD.values()):
                m.cpu_idle_w, m.gpu_idle_w, m.idle_at = before      # work arrived: discard
        if _sleep_or_drain(60):
            return


# What each worker holds right now: {worker index: subjob_id or None}. Read by the
# heartbeat thread; each worker writes only its own slot.
_HELD: Dict[int, Optional[str]] = {}
HEARTBEAT_S = float(os.environ.get("MESHEMBED_HEARTBEAT_S", "10") or "10")


def agent_host_skip(env: Dict[str, str], platform: Optional[str] = None) -> Optional[str]:
    """W-1 (v0.3.80; auditor F80-1): the closed reason the agent host does not start, decided BEFORE anything of it is
    imported. v0.3.79 imported agent_daemon (grp/pwd at its top) on every start, so every Windows node crashed."""
    if env.get("MESHEMBED_AGENT_HOST") != "1":
        return "agent_host_off"
    if not (platform or sys.platform).startswith("linux"):    # read at call time, never bound at import
        return "agent_host_linux_only"
    return None


def _start_agent_host(cfg: Config) -> str:
    skip = agent_host_skip(dict(os.environ))
    if skip:
        if skip == "agent_host_linux_only":
            log.warning("agent host not started: %s", skip)  # the flag is set on a machine that cannot host it
        return skip
    from pathlib import Path as _Path

    def node_post(path, body, timeout):
        r = requests.post(f"{cfg.backend_url}{path}", json=body, headers=_headers(cfg.api_key), timeout=timeout,
                          allow_redirects=False)
        return r.status_code, (r.json() if r.status_code == 200 and r.content else None)

    def node_get(path, timeout):
        r = requests.get(f"{cfg.backend_url}{path}", headers=_headers(cfg.api_key), timeout=timeout,
                         allow_redirects=False)
        return r.status_code, (r.json() if r.status_code == 200 else None)

    def lane_post(path, body, headers, timeout):            # the lane key is added by the bridge, never by the agent
        r = requests.post(f"{cfg.backend_url}{path}", json=body, headers={**headers, "Content-Type": "application/json"},
                          timeout=timeout, allow_redirects=False)
        try:
            return r.status_code, r.json()
        except ValueError:
            return r.status_code, None
    try:
        from . import agent_daemon                          # inside the try: an import failure never ends the node
        return agent_daemon.start(cfg.node_id, dict(os.environ), _Path.home() / ".meshembed", node_post=node_post,
                                  node_get=node_get, lane_post=lane_post, stop=_DRAIN)
    except Exception as exc:                                # never takes the node down
        log.warning("agent host not started: %s", type(exc).__name__)
        return "agent_host_error"


_SERVE_DUTY: Any = None
_SERVE_THREAD: Optional[threading.Thread] = None     # kept for the OS restart's leave (joined for up to 120 s)
_SERVE_OFF = "serve_off"
_SERVE_LIMITS: Optional[Dict[str, Any]] = None


def _serve_paused() -> bool:
    try:
        from . import pause
    except ImportError:
        return True                                  # no pause module to ask = paused (fail closed)
    return pause.paused()


def _start_serve_duty(cfg: Config) -> str:
    """S-D: start the serve duty thread, or record why it stays off (hw.serve.reason)."""
    global _SERVE_DUTY, _SERVE_OFF, _SERVE_THREAD
    try:                                                # W-3 (v0.3.80): the import and why_off inside the try
        from . import serve_duty as SDY
        off = SDY.why_off(dict(os.environ))
    except Exception as exc:                          # never takes the node down
        log.warning("serve duty not started: %s", type(exc).__name__)
        _SERVE_OFF = "serve_error"
        return "serve_error"
    if off:
        _SERVE_OFF = off
        return off

    def node_post(path, body, timeout):
        r = requests.post(f"{cfg.backend_url}{path}", json=body, headers=_headers(cfg.api_key), timeout=timeout,
                          allow_redirects=False)
        return r.status_code, (r.json() if r.status_code == 200 and r.content else None)
    try:
        duty = SDY.ServeDuty(cfg.node_id, node_post, gate=lambda: _gate_reason(_SERVE_LIMITS),
                             paused=_serve_paused, stage=SDY.stage_from_catalogue,
                             model_id_for=SDY.model_id_from_catalogue, staging=SDY.STAGING)   # SERVE-DISK-1 P1
        _SERVE_THREAD = threading.Thread(target=duty.run, args=(_DRAIN,), name="meshembed-serve", daemon=True)
        _SERVE_THREAD.start()
        _SERVE_DUTY = duty
        return "started"
    except Exception as exc:                          # never takes the node down
        log.warning("serve duty not started: %s", type(exc).__name__)
        _SERVE_OFF = "serve_error"
        return "serve_error"


def _heartbeat_payload(cfg: Config) -> Dict[str, Any]:
    p = {"node_id": cfg.node_id, "process_boot_id": PROCESS_BOOT_ID,
         "holding": sorted(s for s in list(_HELD.values()) if s),
         "gate_reason": _GATE}
    try:                                          # IO-CAP (IC-7): what the node's applier put in force / refused
        from . import limits_client
        applied = limits_client.report()
        if applied is not None:
            p["limits_applied"] = applied
    except Exception as exc:                      # never let the report stop the heartbeat
        log.debug("limits report failed: %s", type(exc).__name__)
    try:                                          # P2 phase 2: the machine's own four numbers (a desktop only; see telemetry.py)
        from . import telemetry
        blk = telemetry.block(_is_laptop, _battery_report, _GATE, cfg.backend_url)
        if blk is not None:
            p["telemetry"] = blk
    except Exception as exc:                      # telemetry can never stop or change a heartbeat
        log.debug("telemetry omitted: %s", type(exc).__name__)
    return p


def _post_heartbeat(cfg: Config) -> dict:
    """POST one heartbeat and note its round trip for the NEXT beat's telemetry (the note never raises and never changes the answer)."""
    t0 = time.monotonic()
    resp = _post(cfg.backend_url, "/node_heartbeat", _heartbeat_payload(cfg), cfg.api_key)
    try:
        from . import telemetry
        telemetry.note_rtt(time.monotonic() - t0)
    except Exception:
        pass
    return resp


def _sync_io_limits(limits: Optional[Dict[str, Any]]) -> None:
    """IO-CAP: hand changed disk/memory/CPU caps to the root applier (Linux) or the in-process IO priority."""
    try:
        from . import limits_client
        limits_client.sync(limits)
    except Exception as exc:                      # never let a cap stop the node
        log.warning("io limits not handed over: %s", type(exc).__name__)


_LIMITS_FETCH_LOCK = threading.Lock()
# LG-2 (auditor 2026-11-09T11:13:52Z): WHY the node is not pulling while its limits are unknown, a closed class:
# heartbeat_refused_401 / _403 / _404, heartbeat_unanswered, no_limits_in_reply. None = not waiting.
_LIMITS_WAIT_REASON: Optional[str] = None
LIMITS_WAIT_LOG_EVERY_S = 300.0


def _pull_state_path():
    from pathlib import Path
    return Path.home() / ".meshembed" / "pull_state.json"


def _write_pull_state(reason: Optional[str]) -> None:
    """LG-2: a refused heartbeat stops pulling, so it must be visible to the owner: `maintenance status` reads this
    file. Written 0600 while waiting, removed once the limits are known. Never raises."""
    try:
        p = _pull_state_path()
        if reason is None:
            p.unlink(missing_ok=True)
            return
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(".tmp")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({"paused": "limits_unknown", "reason": reason, "since": int(time.time())}, fh)
        os.replace(str(tmp), str(p))
    except Exception as exc:                       # never let a status file stop the loop
        log.debug("pull state not written: %s", type(exc).__name__)


def _limits_wait_message(reason: Optional[str]) -> str:
    if reason and reason.startswith("heartbeat_refused_"):
        return (f"heartbeat REFUSED (HTTP {reason.rsplit('_', 1)[1]}): this node's key may not be bound to it -- "
                "not pulling work until the owner's limits are known")
    if reason == "no_limits_in_reply":
        return "the heartbeat reply carried no limits (older backend?) -- not pulling work until they are known"
    return "the heartbeat is unanswered -- not pulling work until the owner's limits are known"


def _fetch_limits_now(cfg: Config) -> bool:
    """LIMITS-GAP (ii) (auditor LOW-MEDIUM + DESIGN GO 2026-11-09T10:51:29Z): ONE synchronous heartbeat, so the
    first pull after a start runs with the owner's limits instead of none. True when its reply carried
    resource_limits (then in _HB_LIMITS). Any failure, a refusal (401 / 403 / 404) included, is False: the caller
    does NOT pull and retries; it never falls back to no limits. Single-flight across worker threads."""
    global _HB_LIMITS, _LIMITS_WAIT_REASON
    if not _LIMITS_FETCH_LOCK.acquire(blocking=False):
        return False                               # another worker is asking right now; the caller waits and retries
    try:
        resp = _post_heartbeat(cfg)
        if isinstance(resp, dict) and "resource_limits" in resp:
            _HB_LIMITS = resp.get("resource_limits") or {}
            _sync_io_limits(_HB_LIMITS)
            return True
        _LIMITS_WAIT_REASON = "no_limits_in_reply"
        return False
    except Exception as exc:
        status = getattr(getattr(exc, "response", None), "status_code", None)
        _LIMITS_WAIT_REASON = (f"heartbeat_refused_{status}" if status in (401, 403, 404)
                               else "heartbeat_unanswered")
        log.debug("limits fetch failed (%s): %s", status, type(exc).__name__)
        return False
    finally:
        _LIMITS_FETCH_LOCK.release()


def _heartbeat_loop(cfg: Config) -> None:
    """Every HEARTBEAT_S: POST /node_heartbeat with the subjobs held.

    The backend releases anything assigned to this node that it does not list
    (an assignment lost on the way -- job-b9ee84c5, 2026-09-27, sat 30 min), and
    everything of a node that stops heartbeating. A backend without the endpoint
    (404) is left alone: the heartbeat backs off to every 10 min, as does a
    refused one (401/403: the route enforces a key BOUND to this node, so a
    shared or unbound key is refused; a 401 here never counts toward the
    get_job strikes that decommission a node).
    """
    wait = HEARTBEAT_S
    while not _DRAIN.is_set():
        if _sleep_or_drain(wait):
            return
        try:
            resp = _post_heartbeat(cfg)
            if isinstance(resp, dict) and "resource_limits" in resp:
                global _HB_LIMITS
                _HB_LIMITS = resp.get("resource_limits") or {}
                _sync_io_limits(_HB_LIMITS)        # a gated daemon does not poll: the heartbeat carries the change
            if isinstance(resp, dict) and (resp.get("split_revoked") or resp.get("split_live")):
                _split_from_heartbeat(resp)
            wait = HEARTBEAT_S
        except Exception as exc:
            status = getattr(getattr(exc, "response", None), "status_code", None)
            wait = 600.0 if status in (401, 403, 404) else HEARTBEAT_S
            log.debug("heartbeat failed (%s): %s", status, exc)


PATH_HEAL_SUMMARY = "/var/lib/meshembed-path-heal/summary.json"


def _path_heal_report(path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """PATH-LIMIT HT-3: the heal timer's root-written summary, only the known units and only ints/bools, or None."""
    try:
        with open(path or PATH_HEAL_SUMMARY, encoding="utf-8") as f:
            d = json.load(f)
    except (OSError, ValueError):
        return None
    from .path_heal import UNITS
    out = {}
    for u in UNITS:
        r = d.get(u) if isinstance(d, dict) else None
        if isinstance(r, dict) and isinstance(r.get("heals_24h"), int) and not isinstance(r.get("heals_24h"), bool) \
                and 0 <= r["heals_24h"] < 1000 and isinstance(r.get("stopped"), bool):
            if r["heals_24h"] or r["stopped"]:
                out[u] = {"heals_24h": r["heals_24h"], "stopped": r["stopped"]}
    return out or None


def _split_from_heartbeat(resp: Dict[str, Any]) -> None:
    """SO-3 / SO-4 (SPLIT-ORPHAN, auditor 2026-11-03 12:38:44Z + 13:14:55Z): a GATED or BUSY daemon does not call
    get_job, so the heartbeat carries the truth about its split plans: the LOST ids are relayed to the root launcher
    (once, the SO-1 path), and the LIVE ids renew the launcher's lease for the plans this daemon handed over. Never an
    error path for the heartbeat itself."""
    try:
        from . import split_handoff
        split_handoff.relay_revocations(resp.get("split_revoked"))
        split_handoff.renew_live(resp.get("split_live"))
    except Exception as exc:
        log.warning("split heartbeat relay/renew failed: %s", type(exc).__name__)


def _worker_loop(cfg: Config, encoder: Encoder, idx: int = 0,
                 primary: bool = True) -> None:
    """One poll -> encode -> report worker.

    The loop is synchronous, so a single worker holds at most ONE subjob at a
    time regardless of what max_chunks advertises. Run N of these to actually use
    a node's capacity. `primary` gates the once-per-node duties (signed quote,
    location probe, self-update, model allow-list) so they fire once per cycle
    rather than N times. The encoder cache is RLock-protected, so sharing one
    encoder across workers is safe.
    """
    is_primary = primary
    backoff = cfg.poll_min_s
    jobs_done = 0
    # Reservation (resource_limits) cached from each /get_job response. Used to
    # honor pause_when_busy before pulling work (increment 2 enforcement).
    node_limits: Dict[str, Any] = {}
    # LIMITS-GAP: {} above is "not known yet", not "no limits"; nothing is pulled until a heartbeat or a reply has
    # carried the owner's limits. The wait before each retry doubles from 5 s to 60 s.
    limits_known = False
    limits_wait_logged: Optional[str] = None       # LG-2: the reason last logged while waiting (None = not waiting)
    limits_wait_logged_at = 0.0
    limits_wait_s = 5.0
    # Last self-update failure, reported to the backend on the next poll so OTA
    # failures are visible in the dashboard/logs instead of vanishing silently.
    last_update_error: Optional[str] = None
    # Operator model allow-list currently applied to the encoder; re-applied
    # only when /get_job reports a different set. None = not applied yet (BP-N2): the FIRST reply always applies
    # its list and runs the warm pass, an empty list included (an empty frozenset used to equal [] and skip it).
    served_applied: Optional[frozenset] = None
    # Layer E.2 cadence: every N polls, attempt a signed quote. Default
    # 60 polls (~30min at the default 30s poll); can be tuned via env.
    quote_cadence = max(1, int(os.environ.get("MESHEMBED_QUOTE_EVERY_N_POLLS", "60") or "60"))
    quote_counter = 0
    # Location triangulation cadence: every N polls, run the landmark RTT
    # probe (~20min at the default 30s poll). The backend only hands out a
    # plan when landmarks are configured, so on fleets without triangulation
    # this is a cheap no-op POST.
    probe_cadence = max(1, int(os.environ.get("MESHEMBED_PROBE_EVERY_N_POLLS", "40") or "40"))
    probe_counter = 0

    while True:
        # Holding nothing at the top of every iteration: whatever this worker
        # held was reported (or failed) in the previous one. Cleared here rather
        # than after the report so an exception escaping an iteration can never
        # leave a stale "holding" behind in the heartbeat.
        _HELD[idx] = None
        # Drain check BEFORE pulling work: never accept a new subjob once a
        # shutdown has been requested.
        if _DRAIN.is_set():
            log.info(
                "drain: stopping cleanly — no work in flight (completed %d subjob(s))",
                jobs_done,
            )
            break

        # Layer E.2: signed TPM quote, opportunistic. We don't block
        # the job loop on attestation -- if it fails, we just stay at
        # E.1. The backend marks `quote_signature_status` accordingly.
        quote_counter += 1
        if is_primary and quote_counter >= quote_cadence:
            quote_counter = 0
            try:
                _attempt_signed_quote(cfg)
            except Exception as exc:
                log.debug("signed_quote_attempt_failed: %s", exc)

        probe_counter += 1
        if is_primary and probe_counter >= probe_cadence:
            probe_counter = 0
            try:
                _attempt_location_probe(cfg)
            except Exception as exc:
                log.debug("location_probe_attempt_failed: %s", exc)

        # Reservation enforcement: if the operator set pause_when_busy and the
        # owner is actively using the box (beyond their reserved headroom), back
        # off WITHOUT pulling work, so MeshEmbed never competes with the owner.
        # Recheck on a short fixed interval so we resume promptly when they stop.
        # A gated daemon does not poll, so take the limits from the heartbeat
        # when it carries them: the owner may have just switched a gate off.
        if _HB_LIMITS is not _UNSET:
            node_limits = _HB_LIMITS
            limits_known = True
        # LIMITS-GAP (ii): never pull before the owner's limits are known. They used to be learned only from a
        # get_job reply, so the first pull after every start (every OTA restart, fleet-wide) ran with none.
        if not limits_known:
            if _fetch_limits_now(cfg):
                node_limits = _HB_LIMITS
                limits_known = True
            else:
                # LG-2: say so LOUDLY (a node that silently stops pulling looks like an outage): a WARNING when the
                # wait starts or its reason changes and every LIMITS_WAIT_LOG_EVERY_S, plus the status file.
                why = _LIMITS_WAIT_REASON or "heartbeat_unanswered"
                now = time.monotonic()
                if is_primary and (why != limits_wait_logged or now - limits_wait_logged_at >= LIMITS_WAIT_LOG_EVERY_S):
                    log.warning("limits: %s", _limits_wait_message(why))
                    if why != limits_wait_logged:
                        _write_pull_state(why)
                    limits_wait_logged, limits_wait_logged_at = why, now
                if _sleep_or_drain(limits_wait_s):
                    continue  # drain requested -> loop top breaks out
                limits_wait_s = min(limits_wait_s * 2, 60.0)
                continue
        if limits_wait_logged:
            if is_primary:
                log.warning("limits: the owner's limits are known -- pulling work again")
                _write_pull_state(None)
            limits_wait_logged = None
        global _GATE, _SERVE_LIMITS, _GATE_BUSY_ROUNDS
        reason = _gate_reason(node_limits)
        _SERVE_LIMITS = node_limits                  # S-D: the serve duty's gate uses the same limits
        if is_primary:
            _GATE = reason
        if is_primary and reason is None:
            _GATE_BUSY_ROUNDS = 0                    # a free round of the primary ends its run of busy rounds
        if reason is not None:
            log.info("gate: %s -> not pulling work this cycle", reason)
            if is_primary:
                # SPLIT-RECLAIM-UNREACHED (auditor-3 22:49:43Z): the round stops here, so the line that releases a split
                # share for the owner (after the poll) is never reached while a gate is on. Released in this round.
                # auditor-3 23:02:37Z: "busy" comes from one sample of 0.3 s, so it releases only from the third gated
                # round in a row; every other word releases at once.
                _GATE_BUSY_ROUNDS = _GATE_BUSY_ROUNDS + 1 if reason == "busy" else 0
                if reason != "busy" or _GATE_BUSY_ROUNDS >= 3:
                    try:
                        from . import split_handoff
                        split_handoff.reclaim_for_owner(reason)
                    except Exception as exc:
                        log.warning("split owner reclaim failed: %s", type(exc).__name__)
            if _sleep_or_drain(max(cfg.poll_min_s, 15)):
                continue  # drain requested -> loop top breaks out
            continue

        # The real pause, before every poll (auditor P-c): a pause made while the node runs stops it here.
        from . import pause as _pause
        _pause.enforce("poll")
        # Fresh installed_models snapshot per poll -- captures any
        # lazy-loaded models that came in during the last cycle.
        resp = _poll(
            cfg,
            installed_models=encoder.installed_models() + _llm_installed(cfg),
            last_update_error=last_update_error,
        )
        last_update_error = None  # reported once; clear so we don't repeat it
        # Cache the operator's reservation for the next loop's pause check. LIMITS-GAP (i): only from a reply that
        # carries them; a failed poll returns {} and used to wipe them for the next pull (probe 2026-11-09).
        if "resource_limits" in resp:
            node_limits = resp.get("resource_limits") or {}
            limits_known = True

        # B2 (2026-12-23): give an idle embedding model's memory back; never waits (a busy encoder is skipped).
        if is_primary:
            try:
                encoder.release_idle()
            except Exception as exc:
                log.warning("embedding idle release failed: %s", type(exc).__name__)
        # M2 #5a: signed split plans naming this node -> verified, then handed to the ROOT
        # launcher (the daemon itself starts nothing). Off unless MESHEMBED_ENABLE_SPLIT=1.
        if is_primary and ("split_observed_ip" in resp or resp.get("split_revoked")):
            try:
                from . import split_handoff
                split_handoff.set_observed(resp.get("split_observed_ip"))
                split_handoff.relay_revocations(resp.get("split_revoked"))
            except Exception as exc:
                log.warning("split revocation relay failed: %s", exc)
        # SPLIT-SERVE head 5 (owner-reclaim): while the owner-first gate says no, a plan held for the launcher is
        # released and no NEW plan is handed over.
        _split_gate = None
        if is_primary:
            try:
                from . import split_handoff
                _split_gate = _gate_reason(node_limits) or ("paused" if _serve_paused() else None)
                # auditor-3 02:07:18Z, point 2: "busy" is one sample, read a second time here after a free first read; it
                # releases nothing here (the run of three is counted in the gated branch only). Other words as before.
                if _split_gate != "busy":
                    split_handoff.reclaim_for_owner(_split_gate)
            except Exception as exc:
                log.warning("split owner reclaim failed: %s", type(exc).__name__)
        if is_primary and resp.get("split_plans") and not _split_gate:
            try:
                from . import split_handoff
                # B4d: the models are released directly before the request is written, for a split plan only
                split_handoff.handoff(resp.get("split_plans"), cfg.node_id,
                                      before_request=lambda _body: encoder.release_for_split(wait_s=10.0))
            except Exception as exc:
                log.warning("split handoff failed: %s", exc)
        # CANARY-HOLD (b): drop the batch copy the backend names, between items only (unload_for_split never waits)
        if resp.get("unload_models") and _LLM_RUNNER is not None:
            for _mid in _unload_ids(resp.get("unload_models")):
                try:
                    _LLM_RUNNER.unload_for_split(_mid)
                except Exception as exc:
                    log.warning("unload_models failed: %s", type(exc).__name__)
        # S-D: every SUCCESSFUL get_job response (non-empty; _poll returns {} on failure) is the serve duty's
        # intake. A response without serve_plans, or without the active plan, revokes it (auditor 19:53Z (b)).
        if is_primary and resp and _SERVE_DUTY is not None:
            try:
                _SERVE_DUTY.on_get_job(resp)
            except Exception as exc:
                log.warning("serve duty intake failed: %s", type(exc).__name__)

        # Admin "Probe now": the backend flagged an on-demand landmark RTT probe
        # for this poll (POST /admin/nodes/{id}/probe-location) — run it now
        # instead of waiting for the ~40-poll cadence counter.
        if is_primary and resp.get("probe_now"):
            try:
                _attempt_location_probe(cfg)
            except Exception as exc:
                log.debug("probe_now_attempt_failed: %s", exc)

        # The lend envelope's CPU half, applied every poll so a change from
        # the dashboard takes effect without a restart, and re-applied after
        # any library that resets thread counts (docs/NODE_RESOURCE_CAP.md).
        if is_primary:
            _sync_io_limits(node_limits)
        # WF-R1 (auditor 2026-11-09T12:09:14Z): the owner's limits reach llm FIRST and in their own try. Since WF-3b
        # they also decide DOWNLOADS (max_ram_gb, reserve_ram_gb), so a failing CPU cap must never drop them.
        try:
            from . import llm as _llm_limits
            _llm_limits.set_limits(node_limits)
        except Exception as exc:                 # never let it stop the node
            log.warning("llm: owner limits not applied: %s", type(exc).__name__)
        try:
            from .resources import apply_cpu_cap
            apply_cpu_cap(node_limits)
        except Exception as exc:                 # never let a cap stop the node
            log.warning("cpu cap not applied: %s", type(exc).__name__)

        # Operator "field of play": serve ONLY the models the operator pinned.
        # Apply on change, on a background thread (preloading can be slow).
        #
        # The operator's list is ONE mixed namespace -- embedding and GGUF ids
        # together -- and it used to reach both halves of the daemon unsplit.
        # The encoder half then advertised generation ids it cannot run, with
        # sha "" (node 186, 2026-09-21/22: 37 customer items routed to a node
        # with no llama_cpp), and tried to load them from Hugging Face as
        # sentence-transformers models (node 187, 2026-09-24, a 401). So the
        # encoder now gets only the embedding ids; the warm pass still gets the
        # whole list, because for it the list is the PERMISSION to download.
        #
        # Built from the RESPONSE LIST, not the frozenset: iterating a frozenset
        # gives an order that differs between daemon restarts (Python
        # randomises string hashing per process), and the encoder warms a
        # PREFIX of what it is given -- so which models were resident changed
        # across restarts with no configuration change. The frozenset is kept
        # only for change detection, which is what it is good for.
        #
        # ONLY from a real reply (BP-N): every GetJobResponse carries pinned_models (a list or null), while a failed
        # poll returns {}. Read as [], a network error used to CLEAR the encoder's field of play and start a warm
        # pass with NO allow-list until the next good poll (probe 2026-11-09, developer2).
        ticks_known = "pinned_models" in resp
        pinned_list = [m for m in (resp.get("pinned_models") or []) if m]
        pinned = frozenset(pinned_list)
        if is_primary and ticks_known:
            try:
                from .llm import set_pinned as _llm_set_pinned
                _llm_set_pinned(pinned_list)       # BP-N1: what may be ADVERTISED, every reply, before any warm pass
            except Exception as exc:                # never let it stop the poll loop
                log.warning("llm: ticks not applied: %s", type(exc).__name__)
        if is_primary and ticks_known and pinned != served_applied:
            served_applied = pinned
            threading.Thread(
                target=encoder.set_served_models,
                args=(_embedding_only(pinned_list),),
                name="meshembed-field-of-play",
                daemon=True,
            ).start()
            # The FULL list is the permission for generation weights: an
            # unpinned model is not downloaded, not merely not served. Passing
            # the generation subset instead would be wrong: an operator who
            # pinned only embedding models gives an empty subset, `or None`
            # means "no allow-list", and the node would download every
            # catalogue model it was never permitted.
            threading.Thread(
                target=_llm_warm, args=(pinned_list or None,),
                name="meshembed-llm-warm", daemon=True,
            ).start()

        # Auto-update channel: operator clicked "Update now" in the
        # dashboard; backend signals us to upgrade. Exec the platform
        # installer for the target tag and exit so the supervisor
        # restarts us with the new code. The signal is one-shot --
        # backend already flipped update_started_at, so re-polling
        # won't repeat the install.
        if is_primary and _DELEGATED["tag"]:
            _err = _delegated_update_error(_DELEGATED["tag"])
            if _err:
                last_update_error = _err
                _DELEGATED["tag"] = None
        if is_primary and resp.get("update_now"):
            target = resp.get("update_target_tag") or "main"
            log.warning(
                "Operator requested self-update -> %s. Running installer and exiting.",
                target,
            )
            try:
                outcome = _perform_self_update(target)
            except Exception as exc:
                log.error("self-update failed: %s -- staying on current version", exc)
                last_update_error = f"{target}: {str(exc)[:440]}"
                _sleep_or_drain(backoff)
                backoff = min(backoff * 2, cfg.poll_max_s)
                continue
            if outcome == "delegated":
                # The root updater does the work and restarts us; keep serving.
                _DELEGATED["tag"] = target
                _sleep_or_drain(backoff)
                continue
            # _perform_self_update sys.exits when the installer
            # succeeds; this line is only reached if it returns
            # (it shouldn't on success).
            log.warning("self-update returned without exiting -- exiting now")
            import sys as _sys
            _sys.exit(0)

        # L2 lifecycle (dashboard Start / Stop / Restart): see _apply_lifecycle.
        if is_primary and _apply_lifecycle(resp):
            continue

        # The operator's inference switch. `llm_enabled` is remembered for the
        # advertise path on every poll; `install_runtime_now` is the one-shot
        # signal to re-run OUR OWN version's signed installer with the flag
        # (same mechanism as an update, same signature check, same exit-and-
        # restart), after which the runtime is present and the models warm.
        if "llm_enabled" in resp:
            global _LLM_ENABLED_BY_BACKEND
            _LLM_ENABLED_BY_BACKEND = resp.get("llm_enabled")
        # Load-adaptive threads ship inert (release train 2026-10-16): the platform switches
        # them on per node with this flag; absent = not decided = off (cpu_load.enabled()).
        if "llm_adaptive_threads" in resp:
            from . import cpu_load as _cl
            _cl.set_backend_flag(resp.get("llm_adaptive_threads"))
        # The model mirror, pushed by the platform (backend/app/model_mirror.py).
        # A value on the poll WINS over this machine's environment while it is
        # set -- the dashboard must be able to correct a stale machine -- and
        # is persisted so a restart before the next poll does not lose it.
        # Absent/empty leaves the environment alone. Safe to adopt from the
        # backend: every fetched file is verified against the signed
        # catalogue before it is loaded, so the source is reach, not trust.
        if is_primary:
            _adopt_mirror(resp.get("gguf_mirror"), resp.get("pinned_models"))
        if is_primary and resp.get("install_runtime_now"):
            from . import __version__ as _cur_ver
            from . import cpu_guard as _cg
            target = f"v{_cur_ver}"
            _miss = _cg.missing_features(_cg.cpu_flags())
            if _miss:
                # The installer would skip the runtime on this CPU anyway, and the
                # backend would ask again on the next poll: never start that loop.
                last_update_error = f"runtime:cpu_unsupported:{','.join(_miss)}"
                log.warning("Operator enabled the inference runtime, but this CPU lacks %s: "
                            "not installing it (embeddings only).", ",".join(_miss))
                resp = dict(resp, install_runtime_now=False)
        if is_primary and resp.get("install_runtime_now"):
            from . import __version__ as _cur_ver
            target = f"v{_cur_ver}"
            log.warning(
                "Operator enabled the inference runtime -> re-running the signed "
                "installer for %s with MESHEMBED_ENABLE_LLM=1 and exiting.", target,
            )
            try:
                _outcome = _perform_self_update(target, enable_llm=True)
            except Exception as exc:
                log.error("runtime install failed: %s -- staying as is", exc)
                last_update_error = f"runtime:{target}: {str(exc)[:430]}"
                _sleep_or_drain(backoff)
                backoff = min(backoff * 2, cfg.poll_max_s)
                continue
            if _outcome == "delegated":
                # INF-HARD: the root updater installs the runtime and its installer restarts us. Keep serving, as the
                # ordinary delegated update does, so a refusal or failure (runtime_already_present, rate_limited,
                # installer_exit_N) reaches the backend as last_update_error instead of vanishing with an exit.
                _DELEGATED["tag"] = target
                _sleep_or_drain(backoff)
                continue
            log.warning("runtime install returned without exiting -- exiting now")
            import sys as _sys2
            _sys2.exit(0)

        assignment = resp.get("assignment")
        assignment_received = time.monotonic()      # RT-1a: the report's retries end before the item's timeout

        # Ban awareness: the backend enforces a ban by returning assignment=None
        # (see main.py get_job), which on its own is indistinguishable from "no
        # work available" — a banned daemon used to poll forever at full rate
        # with no idea why it was idle. The backend now says so explicitly; we
        # surface it to the operator and slow the poll right down, since nothing
        # will be assigned until the ban expires.
        if resp.get("banned"):
            log.warning(
                "NODE BANNED by backend — no work will be assigned. reason=%s. "
                "Polling slowly until the ban lifts; see the dashboard for details.",
                resp.get("ban_reason") or "unspecified",
            )
            if _sleep_or_drain(max(cfg.poll_max_s, 60)):
                continue  # drain requested -> loop top breaks out
            continue

        # Free an idle generation model (MESHEMBED_LLM_IDLE_TTL_S) on every cycle,
        # busy or not -- a node kept busy with embeddings must still give the
        # memory back -- unless this item is itself generation work, which will
        # use or replace the resident model anyway.
        if _LLM_RUNNER is not None and (assignment or {}).get("job_type") != "llm_batch":
            _LLM_RUNNER.unload_if_idle()

        if assignment is None:
            if _sleep_or_drain(backoff):
                continue  # drain requested -> loop top breaks out
            backoff = min(backoff * 2, cfg.poll_max_s)
            continue

        backoff = cfg.poll_min_s
        _HELD[idx] = assignment.get("subjob_id")
        error: Optional[str] = None
        embed_reply_to: Optional[str] = None
        sealed_claim: Optional[dict] = None
        # Phase 1B e2e: confidential/restricted assignments carry an
        # `encrypted_payload` envelope instead of plaintext `texts`. Decrypt
        # in-memory with the daemon's X25519 privkey. On any decrypt failure
        # we fail the subjob — NEVER fall back to hash-embed, which would
        # return a bogus (and leaked-as-real) result for a confidential job.
        enc_env = assignment.get("encrypted_payload")
        if enc_env and assignment.get("job_type") == "llm_batch":
            # Sealed generation item: opened as an OBJECT inside the LLM branch
            # below, not as a texts list here.
            texts = []
        elif enc_env:
            try:
                # E2E-V: the sealed object may name a reply key; then the VECTORS
                # go back sealed to it (_seal_vectors), not in the clear.
                from .crypto import open_envelope_json
                _sealed_obj = open_envelope_json(cfg.encryption_privkey, enc_env)
                texts = _sealed_obj["texts"]
                embed_reply_to = _sealed_obj.get("reply_to")
            except Exception as exc:
                texts = []
                error = f"decrypt_error:{_safe_error(exc)}"
                log.error(
                    "Payload decrypt failed: subjob=%s err=%s",
                    assignment.get("subjob_id"), exc,
                )
        else:
            texts = assignment.get("texts", []) or []
        log.info(
            "Job received: job=%s subjob=%s texts=%d%s",
            assignment["job_id"], assignment["subjob_id"], len(texts),
            " (e2e)" if enc_env else "",
        )

        t_wall = time.perf_counter()
        _ptoken = _power_begin()
        embeddings: list = []
        gpu_seconds: float = 0.0
        # Multimodel (2026-05-23): assignments now carry the model the
        # client requested. Hybrid lazy-load means the cache may miss
        # and load a new model on the fly. If load fails, encoder
        # returns sha="" and the backend handles it per its strict-sha
        # policy.
        assignment_model = assignment.get("model") or encoder.default_model_name
        model_sha_used: Optional[str] = None
        output_tokens: Optional[int] = None
        input_tokens: Optional[int] = None
        confidence: Optional[float] = None
        load_ms: Optional[int] = None

        is_llm = assignment.get("job_type") == "llm_batch"

        if error is None and is_llm:
            # Batch generation (docs/LLM_INFERENCE_DESIGN.md). The completion
            # travels in the same field a vector would, as a one-element list,
            # so the result signature, at-rest encryption, delete-on-delivery
            # and the retention cron apply to it without a branch.
            #
            # There is NO fallback here, unlike encode(): a wrong vector is
            # detectable downstream by its model sha, a wrong completion is
            # not detectable at all. A node that cannot generate correctly
            # fails the subjob and says why.
            try:
                from . import llm as _llm
                spec = _llm.spec_for(assignment_model)
                if spec is None:
                    raise RuntimeError(f"model_not_in_catalog:{assignment_model}")
                split_plan = assignment.get("split_plan_id")
                # M2 #5b: an item of a split plan this node coordinates runs on the plan's
                # engine (UNIX socket); the model is spread over the plan's stages, so the
                # single-node memory fit does not apply to it.
                if not split_plan:
                    if not _llm.fits_now(spec):
                        # Not a failure: back to the queue at once, no retry counted
                        # (backend report_result.declined).
                        raise _Declined("insufficient_memory")
                item = _llm_item(assignment, cfg)
                # Phase 1C: a sealed item may carry the customer's reply key.
                # It is addressing, not prompt -- strip it before the model
                # sees the item, and seal the completion to it afterwards.
                reply_to = item.pop("reply_to", None) if isinstance(item, dict) else None
                if split_plan:
                    from . import split_engine as _se
                    if _se.status().get("plan_id") != split_plan:
                        raise _se.SplitInfraError("split_engine_down")   # M3 A2: not this plan's engine
                    gen = _se.generate(item, assignment.get("model_params") or {}, spec.sha256,
                                       prompt_cache=assignment.get("prompt_cache") is True)
                else:
                    gen = _llm_runner().generate(
                        spec, item, assignment.get("model_params") or {}
                    )
                embeddings = _seal_completion(gen.text, reply_to, assignment)
                gpu_seconds = gen.seconds
                output_tokens = gen.output_tokens
                input_tokens = gen.input_tokens
                model_sha_used = gen.model_sha
                confidence = gen.confidence
                load_ms = int(getattr(gen, "load_seconds", 0.0) * 1000)
            except _Declined as exc:
                error = f"declined:{exc}"
                log.warning("Generation declined (%s): not enough memory to load %s right now",
                            exc, assignment_model)
            except Exception as exc:
                _code = getattr(exc, "code", None)
                if _code in ("split_stage_unreachable", "split_engine_down", "split_engine_error"):
                    error = _code                      # M3 A2: the bare closed code, never engine text
                    log.error("Split chain fault: %s", _code)
                else:
                    error = f"generate_error:{_safe_error(exc)}"
                    log.error("Generation failed: %s", _safe_error(exc))
        elif error is None and sealed_mismatch_word(assignment.get("sealed_results"), embed_reply_to) is not None:
            # SEALED-MISMATCH: the piece fails with its word; no vectors are encoded, none go out in clear
            error = sealed_mismatch_word(assignment.get("sealed_results"), embed_reply_to)
            embeddings = []
            log.error("Sealed mismatch: subjob=%s word=%s", assignment.get("subjob_id"), error)
        elif error is None:
            try:
                embeddings, gpu_seconds, model_sha_used = encoder.encode(
                    texts, model_name=assignment_model,
                )
                if embed_reply_to:
                    embeddings, sealed_claim = _seal_vectors(embeddings, embed_reply_to, assignment)
            except Exception as exc:
                error = f"encode_error:{_safe_error(exc)}"
                embeddings = []
                log.error("Encode failed: %s", _safe_error(exc))

        duration_ms = int((time.perf_counter() - t_wall) * 1000)
        power = _power_end(_ptoken)
        # Detection Layer A: record encode duration to track anomalies.
        # If this encode took 3x the established baseline, the next
        # /get_job will report encode_duration_anomaly. Suggests the
        # process was paused (debugger break) or someone hijacked the
        # CPU mid-encode.
        from .runtime_anomalies import record_encode_duration
        if error is None and gpu_seconds > 0:
            record_encode_duration(gpu_seconds)
        if not is_llm:
            # the embedding load stays in the node's own log (auditor-3 00:53:24Z); it is NOT reported as load_ms
            from .encoder import last_encode_load_seconds
            log.info("embed.load_seconds=%.3f", last_encode_load_seconds())
        load_ms = load_ms_for_report(is_llm, load_ms)
        ok = _report(
            cfg, assignment, embeddings, gpu_seconds, duration_ms, error,
            model_sha_used=model_sha_used or None,
            text_count=1 if is_llm else len(texts),
            output_tokens=output_tokens,
            input_tokens=input_tokens,
            confidence=confidence,
            power=power,
            sealed_claim=sealed_claim,
            load_ms=load_ms,
            received_at=assignment_received,
        )

        jobs_done += 1
        status = "OK" if ok and not error else "FAIL"
        # Name the device that did the work. This line used to say "GPU" for
        # everything, and a CPU-only generation on a node with a GPU read as
        # GPU work in the journal (node 739677, 2026-09-24).
        if is_llm:
            try:
                from .llm import gpu_offload_available
                device = "llm/gpu" if gpu_offload_available() else "llm/cpu"
            except Exception:
                device = "llm"
        else:
            device = "encode"
        log.info(
            "Subjob %s [%s] — %dms %.3fs %s (total completed: %d)",
            assignment["subjob_id"], status, duration_ms, gpu_seconds, device, jobs_done,
        )


def no_crash_dumps(platform_name: Optional[str] = None, *, setrlimit=None, wer_set_flags=None) -> str:
    """ABRT-CORE on every OS (auditor 2026-11-03 13:04:26Z + 13:14:55Z item 4: a daemon dump holds the node key, the
    10-17 lesson): the daemon process itself asks for no core / no heap dump, whatever the service manager says.
    POSIX: RLIMIT_CORE 0 (soft and hard; children inherit it). Windows: WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP),
    PROCESS-scoped: a Windows Error Reporting report of this process carries no heap (no system-wide registry change,
    so the owner's other python.exe programs are untouched). Returns what it did, for the log; never raises."""
    name = platform_name or sys.platform
    try:
        if name.startswith("win"):
            if wer_set_flags is None:
                import ctypes
                wer_set_flags = ctypes.windll.kernel32.WerSetFlags          # type: ignore[attr-defined]
            return "wer_noheap" if wer_set_flags(0x1) == 0 else "wer_noheap_failed"
        if setrlimit is None:
            import resource
            setrlimit = lambda: resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        setrlimit()
        return "rlimit_core_0"
    except Exception as exc:                                                 # pragma: no cover - defensive
        return f"failed:{type(exc).__name__}"


def run(cfg: Config) -> None:
    # The REAL pause FIRST (DESIGN_H1 blocker 0.1; auditor P-c): while the elevated pause marker exists the node
    # makes no network call, loads nothing, starts no thread. Presence alone decides.
    from . import pause as _pause
    _pause.enforce("start")
    log.info("crash dumps: %s", no_crash_dumps())             # ABRT-CORE: right after the pause, before anything else
    # Crash-loop guard FIRST, before any optional subsystem can kill the process
    # (docs/DESIGN_CPU_FEATURE_GUARD_2026-10-14.md, C).
    from . import safe_mode as _safe
    _safe.record_start()
    # FX-4-W (0.3.86; 0.3.87 W2): the daemon reads its own token ONCE per start, after the 'crash dumps:' start line (the PB-W read window begins at that
    # line) AND after the crash-loop guard above (auditor 13:00:24Z: a ctypes read can kill a process without an exception, so it must not run before
    # the guard that counts starts; the 0.3.86 call sat before both and ran twice). WARN only; it never blocks or raises.
    try:
        from . import admin_token as _admin_token_start
        _admin_token_start.warn_at_start()
    except Exception:                          # pragma: no cover - defensive
        pass
    try:                                       # W3-c2
        from .pinned_acl import ensure_at_start as _w3
        _w3()
    except Exception:                          # pragma: no cover
        pass
    # Load-adaptive threads: the host's idle cores, sampled in the background
    # (docs/DESIGN_LOAD_AWARE_NODES_2026-10-14.md).
    try:
        from . import cpu_load as _cpu_load
        _cpu_load.start()
    except Exception:                          # pragma: no cover - defensive
        pass
    # A node API key left inline in the systemd unit is readable by every local uid: say so (never the value).
    try:
        from . import unit_check as _unit_check
        _unit_check.warn_if_key_in_unit()
    except Exception:                          # pragma: no cover - defensive
        pass
    # preload=False: do NOT block startup on the (possibly multi-hundred-MB)
    # first-boot model download. We register + start polling immediately so the
    # node is visible to the backend within seconds, then load the default
    # model on a background thread. installed_models() is empty until that
    # finishes; the backend simply doesn't route work to us until the next poll
    # reports the loaded model. (Previously the eager __init__ load blocked
    # registration for minutes — nodes looked offline on first boot and the
    # installer-fleet poll assertion timed out.)
    encoder = Encoder(cfg.model, preload=False)
    encoder.set_room_check(embed_room_ok)              # B1: room is memory: available, reserve, split headroom, need
    if not room_check_on():
        log.warning("encoder.room_check off: embedding models are offered and loaded with no memory check (MESHEMBED_EMBED_ROOM_CHECK=0)")
    threading.Thread(
        target=encoder.ensure_default_loaded,
        name="meshembed-model-preload",
        daemon=True,
    ).start()

    # Generation weights: NO boot warm pass (BP-N2, auditor DESIGN GO 2026-11-09T10:25:37Z). It ran with no list, so
    # it fetched every catalogue model that fit, ticked or not (UNTICK-RUN), and held the single-flight lock while
    # the first poll's pass with the real ticks was dropped. The first get_job reply now always runs the pass
    # (served_applied starts as None), with the owner's ticks.
    # WF-2: then a timed pass every ~30 min (it waits for the ticks itself).
    threading.Thread(target=_warm_timer_loop, name="meshembed-llm-warm-timer", daemon=True).start()

    # Work heartbeat: tells the backend which subjobs this process holds, every
    # HEARTBEAT_S, so stuck work flips in seconds (docs/DESIGN_FAST_FLIP.md).
    threading.Thread(
        target=_heartbeat_loop, args=(cfg,), name="meshembed-heartbeat", daemon=True,
    ).start()
    # Measured power for cost (idle baseline; per-item draw is taken in the worker).
    threading.Thread(target=_power_idle_loop, name="meshembed-power-idle", daemon=True).start()
    # OWNER-MEM (0.3.95): the memory reader, one read every 5 s; its own thread, never the poll's. Always on: the build
    # switch of steps 1 to 3 is removed (the steps are in; the operator's release decides the rollout).
    from . import owner_memory_duty as _omd
    threading.Thread(
        target=_omd.loop,
        args=(threading.Event(),
              lambda: ((_HB_LIMITS or {}).get("reserve_ram_gb") if isinstance(_HB_LIMITS, dict) else None)),
        name="meshembed-owner-memory", daemon=True,
    ).start()
    # AR1 G9: the agent-host duty, ONLY with MESHEMBED_AGENT_HOST=1 on a designated host (signed policy, lane key,
    # mesh-agent, the root-made socket directory); otherwise a closed reason in the log and nothing runs.
    _start_agent_host(cfg)
    # S-D: the serve duty, ONLY on Linux with the root-installed launcher units and MESHEMBED_SERVE=1.
    _start_serve_duty(cfg)
    try:                                                  # OS-UPDATE-RESTARTS-AGENT: the minute thread (Linux); never takes the node down
        _start_os_restart_agent(cfg)
    except Exception as exc:  # noqa: BLE001
        log.warning("os_restart agent not started: %s", type(exc).__name__)
    # OWNER-MEM: the four wires (bindings and both room gates), after the serve duty exists (None when it stays off)
    _wire_owner_memory(encoder, _SERVE_DUTY, lambda: _LLM_RUNNER)
    # M2 #4: overlay RTT probes for split inference, only when the owner enabled split.
    from . import probe as _probe
    if _probe.enabled():
        threading.Thread(
            target=_probe.loop,
            args=(lambda path, payload: _post(cfg.backend_url, path, payload, cfg.api_key, timeout=30),
                  cfg.node_id, _DRAIN),
            kwargs={"post_dated": lambda path, payload: _post_dated(cfg.backend_url, path, payload, cfg.api_key, timeout=30)},
            name="meshembed-split-probe", daemon=True,
        ).start()

    # Stage 1.5 multimodel: report installed_models on every register +
    # poll so the backend can route work appropriately. With the
    # 2026-05-23 hybrid lazy-load encoder this list now reflects the
    # *current cache contents* (not just the default model). Each poll
    # gets a fresh snapshot, so the default model shows up within one cycle
    # of the background preload finishing, and a lazy-loaded model that gets
    # evicted drops out of routing within one cycle.
    # BP-N1: no generation model is advertised until the first get_job reply carries the owner's ticks.
    try:
        from .llm import mark_pins_pending
        mark_pins_pending()
    except Exception as exc:                       # pragma: no cover - defensive
        log.warning("llm: pins-pending not set: %s", type(exc).__name__)
    _write_pull_state(None)                        # LG-2: a state file left by an earlier run is stale
    initial_installed = encoder.installed_models() + _llm_installed(cfg)
    _register(cfg, installed_models=initial_installed)

    # Graceful, bounded drain: signal handlers MUST be installed from the main thread.
    _install_drain_handlers(cfg)

    workers = _worker_count(cfg)
    log.info(
        "Daemon started — backend=%s node_id=%s default_model=%s installed=%d workers=%d",
        cfg.backend_url, cfg.node_id, cfg.model, len(initial_installed), workers,
    )

    if workers == 1:
        # Identical to the pre-concurrency path: no threads, no surprises.
        _worker_loop(cfg, encoder, 0, primary=True)
        _os_restart_leave(cfg)
        _restart_if_requested()
        return

    threads = []
    for i in range(workers):
        t = threading.Thread(
            target=_worker_loop, args=(cfg, encoder, i), kwargs={"primary": i == 0},
            name=f"meshembed-worker-{i}",
        )
        t.start()
        threads.append(t)
    for t in threads:
        t.join()
    _os_restart_leave(cfg)
    _restart_if_requested()


def _os_restart_quiet() -> bool:
    """OS-UPDATE-RESTARTS-AGENT's quiet moment (auditor-3 00:20:35Z items 1-3, 00:27:16Z item 6): no held work, no split
    share, no update of ours pending, between two questions, and the chat not loading a model (a restart would throw that
    away). Any failure to read one of them means "not quiet"."""
    from . import serve_client as _sc
    from . import split_handoff as _sh
    from . import os_restart_caller as _oc
    try:
        split = _sh.split_running()
        loading = bool(_SERVE_DUTY is not None and _SERVE_DUTY.loading())
    except Exception:                                      # noqa: BLE001
        return False
    return _oc.quiet_moment(held=any(_HELD.values()), split_share=bool(split) or loading,
                            delegated=bool(_DELEGATED["tag"]), between_questions=not _sc.ANSWERING.is_set())


def _start_leave_watchdog(cfg: "Config") -> None:
    """The leave's watchdog: starts WITH the drain (on_drain), 120 s, and the code is read when it fires."""
    threading.Thread(target=_drain_watchdog, args=(cfg, os_restart_duty.LEAVE_WAIT_S),
                     kwargs={"code": os_restart_duty.exit_code}, name="meshembed-os-restart-watchdog",
                     daemon=True).start()


def _start_os_restart_agent(cfg: "Config") -> None:
    """OS-UPDATE-RESTARTS-AGENT (auditor-3 00:20:35Z, item 5): the minute thread, on Linux only."""
    if not os_restart_duty.on_linux():
        return

    def read_libs() -> Optional[Dict[str, Any]]:
        try:
            return json.loads(os_restart_duty.LIBS_PATH.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None

    duty = os_restart_duty.Duty(
        drain=_DRAIN, quiet=_os_restart_quiet, paused=lambda: _pause.paused(), on_drain=lambda: _start_leave_watchdog(cfg),
        systemd=os_restart_duty.under_systemd, platform_ok=os_restart_duty.on_linux,
        read_maps=lambda: Path("/proc/self/maps").read_text(encoding="utf-8", errors="replace"),
        read_libs=read_libs, chat_pid=_chat_main_pid)
    os_restart_duty.start(duty)


def _chat_main_pid() -> Optional[int]:
    """The running chat server's process number (the launcher's units), 0 and absent count as none."""
    import subprocess as _sp
    for unit in ("meshembed-serve.service", "meshembed-serve-nodraft.service"):
        out = _sp.run(["systemctl", "show", "-p", "MainPID", "--value", unit], capture_output=True, text=True, timeout=10)
        try:
            pid = int((out.stdout or "").strip() or "0")
        except ValueError:
            pid = 0
        if pid > 0:
            return pid
    return None


def _os_restart_leave(cfg: "Config") -> None:
    """OS-UPDATE-RESTARTS-AGENT's leave (auditor-3 00:20:35Z): the workers are through; the answer thread is joined for up to
    120 s (the watchdog started with the drain, on_drain, with the same code); then exit_after_drain leaves with the code.
    The owner's own restart (_RESTART) goes first and this does nothing."""
    if not os_restart_duty.leave_wanted() or _RESTART.is_set():
        return
    t = _SERVE_THREAD
    if t is not None and t.is_alive():
        t.join(os_restart_duty.LEAVE_WAIT_S)
    log.info("os_restart: leaving after the drain (answer thread %s)", "done" if not (t and t.is_alive()) else "still running")


_LAST_DESIRED_STATE: Optional[str] = None


def _apply_lifecycle(resp: Dict[str, Any]) -> bool:
    """Act on the owner's lifecycle intent from one poll (primary worker only).

    restart_now (one-shot): stop taking work, finish what is held, then run()
    restarts the process -- returns True so the loop goes straight to its drain
    check. 'stopped' needs nothing here (the backend sends no work) beyond
    saying so once when it changes. Returns False otherwise.
    """
    global _LAST_DESIRED_STATE
    if resp.get("restart_now"):
        log.warning("Owner requested a restart from the dashboard: finishing work "
                    "in flight, then restarting.")
        _RESTART.set()
        _DRAIN.set()
        return True
    state = resp.get("desired_state")
    if state is not None and state != _LAST_DESIRED_STATE:
        if state == "stopped":
            log.warning("Stopped by the owner from the dashboard: no work until started again.")
        elif _LAST_DESIRED_STATE == "stopped":
            log.warning("Started by the owner from the dashboard: taking work again.")
        _LAST_DESIRED_STATE = state
    return False


def _restart_if_requested(_execv=os.execv, _exit=sys.exit) -> None:
    """After a drain caused by the owner's restart request, start again.

    Same mechanics as a self-update: re-exec in place on Linux/macOS (no
    dependence on systemd/launchd restarting us), exit NON-zero on Windows so
    the scheduled task's restart-on-failure / watchdog relaunches us.
    """
    if not _RESTART.is_set():
        return
    if platform.system() == "Windows":
        log.warning("Restart requested by the owner -- exiting non-zero for the task to restart us")
        _exit(3)
        return
    log.warning("Restart requested by the owner -- re-executing the daemon in place")
    _execv(sys.executable, [sys.executable, "-m", "meshembed_node", "run"])
