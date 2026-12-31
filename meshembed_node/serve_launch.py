"""MVP 1 (2026-10-21): the ROOT serve launcher -- start meshembed-serve on a verified serve plan, stop it on request.

Same privilege split as split_launch: the unprivileged daemon only REQUESTS, by writing JSON to
`$SVC_HOME/.meshembed/serve-request`; systemd (meshembed-serve-launch.path) runs this module as root with a fixed
argv. Nothing the daemon wrote is trusted:

  {"action": "stop", "reason": "<code>"}   -- always honoured: stopping can only protect the owner (pause, battery,
                                              owner active, memory pressure...). No plan needed.
  {"action": "start", "plan": {envelope}}  -- the serve plan is RE-VERIFIED here (serve_plan: closed schema,
                                              signature by a compiled-in plan key, for THIS node whose id comes from
                                              the root-owned /etc/meshembed-node/node-id, unexpired, unseen nonce).

On start, only these values reach the server, and none of the host settings come from the plan:
  - the two models by sha: /srv/mesh-di/models/<sha>.gguf, root-owned. When missing, it is copied from the
    daemon's staging dir `$SVC_HOME/.meshembed/serve-models/<sha>.gguf` (O_NOFOLLOW, a regular file owned by the
    service user) and kept ONLY if the bytes hash to the sha. G2 re-verifies both at every start.
  - ctx and slots from the plan (bounded by its schema);
  - threads = min(6, physical cores - 2), at least 1; --no-repack below 32 GB available (measured on 160: repack
    adds ~40 % on a Q4_K model). Computed here, from this host.
  - a drop-in 20-owner.conf: MemoryMax = min(available - 1 GiB, 3/4 of RAM), CPUQuota = threads x 100 %.
"""
from __future__ import annotations

import argparse
import grp
import hashlib
import json
import os
import pwd
import re
import stat
import subprocess
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from . import serve_plan as SP
from . import stage_pace as SPACE
from . import split_launch as _SLN
from .split_launch import NODE_ID_FILE, Refused, _ENV, _root_owned, _write, node_id, read_request
from .split_plan_verify import NonceStore, PlanRejected
from .libs_stale import stale_library_loaded

UNIT = "meshembed-serve"
UNIT_NODRAFT = "meshembed-serve-nodraft"   # the SIGNED plan's draft_sha null selects it (auditor 19:22Z (b))
# DS-1: the serve split units (split_launch SERVE_PROBE_UNIT / SERVE_COORD_UNIT; not imported, a test pins them)
SPLIT_SERVE_UNITS = ("meshembed-di-serve-probe", "meshembed-di-serve-coord")
STATE_DIR = Path("/var/lib/meshembed-serve-launch")
ETC = Path("/etc/mesh-di")
MODELS = Path("/srv/mesh-di/models")
UNITS = Path("/etc/systemd/system")
REPACK_BELOW_MB = 32 * 1024
MIN_REMAINING_S = 60          # a plan with less left is refused, never RuntimeMaxSec=0 (auditor F2)
START_MIN_INTERVAL_S = 60     # SD-a (auditor 2026-10-27 19:53Z): at most one start per minute, enforced HERE (root),
                              # since the request file is user-writable; "stop" is never limited
PAUSE_MARKER = Path("/etc/meshembed-node/paused")   # SD-e3: presence alone (pause.py P-c) refuses a start
CHUNK = 1 << 20
# SERVE-DISK-1 (auditor 2026-12-02 05:06:59Z, D-1..D-5): the placement floor and the prune of copies THIS launcher placed.
# Root constants, compiled in: nothing here is read from the daemon's environment or from a request.
SERVE_DISK_FLOOR_GB = 5.0           # G2: placing a copy must leave at least this much free (bavail, D-3)
PRUNE_AFTER_S = 7 * 24 * 3600       # P2: a placed copy unused this long is a candidate
PRESSURE_AFTER_S = 3600             # P2 pressure path: the lowered age when the floor would refuse a placement
PRUNE_EVERY_S = 3600                # the periodic pass runs at most once per hour
PLACED_FILE = "placed.json"         # {sha: {"placed_at": t, "used_at": t}}: only what THIS launcher installed
PRUNE_STAMP = "last-prune"
_SHA_KEY = re.compile(r"^[0-9a-f]{64}$")
MAX_ROUNDS = 8                # F-3a: a request rewritten without end cannot pin the root launcher
RATE_LIMITED = "refused:start_rate_limited"
# IO-CAP IOB-1 (auditor 2026-10-31 19:12Z, 20:28Z IOB-1a..IOB-1d): the limits reconcile runs in its OWN unit (the
# applier's confinement), never in-process here: this unit can write neither the applier's state nor
# meshembed-node.service.d, and ProtectHome hides the data disk it resolves.
LIMITS_RECONCILE_UNIT = "meshembed-limits-reconcile"
LIMITS_RESULT = Path("/var/lib/meshembed-limits-apply/result.json")
LIMITS_START_TIMEOUT_S = 180  # IOB-1b: above the reconcile unit's TimeoutStartSec=120, so a slow pass is not a crash
LIMITS_OK = ("applied", "no_request", "parked:loosen_rate_limited", "not_installed")
LIMITS_RETRY_S = 10           # LIMITS-RETRY: the wait before the one more reconcile of a start


def _limits_reconcile_once(limits_reconcile: Callable[[], str]) -> str:
    try:
        return limits_reconcile()
    except (subprocess.SubprocessError, OSError):
        return "start_failed"
_REASON = re.compile(r"^[a-z_:]{1,40}$")


def physical_cores(sys_cpu: Path = Path("/sys/devices/system/cpu")) -> int:
    cores = set()
    for d in sys_cpu.glob("cpu[0-9]*"):
        try:
            cores.add(((d / "topology/physical_package_id").read_text().strip(),
                       (d / "topology/core_id").read_text().strip()))
        except OSError:
            continue
    return len(cores) or (os.cpu_count() or 1)


def meminfo_mb(path: Path = Path("/proc/meminfo")) -> Dict[str, int]:
    out = {}
    for line in path.read_text().splitlines():
        k, _, v = line.partition(":")
        if k in ("MemTotal", "MemAvailable"):
            out[k] = int(v.split()[0]) // 1024
    return out


def host_settings(cores: int, mem: Dict[str, int]) -> Dict[str, Any]:
    threads = max(1, min(6, cores - 2))
    avail, total = mem["MemAvailable"], mem["MemTotal"]
    return {"threads": threads,
            "repack_flag": "--no-repack" if avail < REPACK_BELOW_MB else "--repack",
            "memory_max_mb": max(512, min(avail - 1024, total * 3 // 4)),
            "cpu_quota_pct": threads * 100}


def _free_bytes(path: Path) -> int:
    """D-3: f_bavail * f_frsize, never f_bfree: root draws on the reserved blocks, the floor must hold for the service
    user too."""
    v = os.statvfs(str(path))
    return int(v.f_bavail) * int(v.f_frsize)


def place_model(sha: str, staging: Path, owner_uid: int, models: Path = MODELS, *,
                free_bytes: Optional[Callable[[Path], int]] = None,
                relieve: Optional[Callable[[int], None]] = None,
                on_installed: Optional[Callable[[str], None]] = None) -> Path:
    """/srv/mesh-di/models/<sha>.gguf, root-owned; copied from staging only if the bytes hash to sha.

    G2 (SERVE-DISK-1): only when the placed file is MISSING, the copy must leave SERVE_DISK_FLOOR_GB free
    (`Refused("model_disk_floor")`), checked after the staging file's checks and before any `.part` exists. The floor is
    a compiled-in root constant. When short, `relieve(need_free_bytes)` (the pressure prune, set by run_once) runs once and the check
    repeats. `on_installed(sha)` is called only after THIS call installed the file (the placed.json record)."""
    free_bytes = free_bytes or _free_bytes
    dst = models / f"{sha}.gguf"
    if dst.exists() and _root_owned(dst):
        return dst
    src = staging / f"{sha}.gguf"
    try:
        fd = os.open(str(src), os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        raise Refused("model_not_staged")
    tmp = dst.with_name(dst.name + ".part")
    installed = False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != owner_uid or st.st_nlink != 1:   # SD-b: one link only
            raise Refused("model_staging_not_regular_or_not_owned")
        floor = int(SERVE_DISK_FLOOR_GB * (1 << 30))
        if free_bytes(models) - st.st_size < floor:          # G2: the bytes that WOULD be copied, from the open fd
            if relieve is not None:
                relieve(floor + st.st_size)               # the free bytes needed
            if free_bytes(models) - st.st_size < floor:
                raise Refused("model_disk_floor")
        # ONE read loop feeds the hash AND the .part: the bytes installed are the bytes hashed, even if the staging
        # file (owned by a non-root user) changes during the copy (auditor 13:46Z TOCTOU condition).
        h = hashlib.sha256()
        pace = SPACE.Pacer(SPACE.mbps())          # SP-CAP: this root process does the write: paced here
        with os.fdopen(os.dup(fd), "rb") as f, open(tmp, "wb") as out:
            for chunk in iter(lambda: f.read(CHUNK), b""):
                h.update(chunk)
                out.write(chunk)
                pace.account(len(chunk))
            out.flush()
            os.fsync(out.fileno())
        if h.hexdigest() != sha:
            raise Refused("model_sha_mismatch")
        os.chmod(tmp, 0o644)
        os.replace(tmp, dst)
        installed = True
    finally:
        os.close(fd)
        if not installed:
            tmp.unlink(missing_ok=True)            # never leave a partial or unverified .part behind
    if on_installed is not None:
        on_installed(sha)
    return dst


# --- SERVE-DISK-1 P2: placed.json (the launcher's own record) and the prune ------------------------------------------
# D-2: root-owned 0600 in STATE_DIR, tmp+fsync+rename like running.json. Missing, unreadable or unparseable = NO prune
# this pass and the file is never rewritten from a bad read (an unparseable file is left as it is). Every key must match
# ^[0-9a-f]{64}$ before it builds a name; a bad key or a bad entry is skipped, never deleted, and kept on a rewrite.

def _load_placed(state: Path) -> Optional[Dict[str, Any]]:
    """The raw dict; {} when the file does not exist yet; None when unreadable/unparseable/not an object."""
    p = state / PLACED_FILE
    try:
        text = p.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    except OSError:
        return None
    try:
        d = json.loads(text)
    except ValueError:
        return None
    return d if isinstance(d, dict) else None


def _save_placed(state: Path, d: Dict[str, Any]) -> None:
    state.mkdir(mode=0o755, parents=True, exist_ok=True)
    tmp = state / (PLACED_FILE + ".tmp")
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, json.dumps(d, sort_keys=True).encode("utf-8"))
        os.fchmod(fd, 0o600)
        os.fsync(fd)                                          # D-2: like running.json, but fsynced
    finally:
        os.close(fd)
    os.replace(tmp, state / PLACED_FILE)


def _entry_times(v: Any) -> Optional[Dict[str, int]]:
    if not isinstance(v, dict):
        return None
    a, b = v.get("placed_at"), v.get("used_at")
    ok = lambda x: isinstance(x, int) and not isinstance(x, bool) and x >= 0   # noqa: E731
    return {"placed_at": a, "used_at": b} if ok(a) and ok(b) else None


def record_placed(state: Path, sha: str, now: float) -> str:
    """Called only after THIS launcher installed the file. A bad file is left alone (the copy is then never pruned)."""
    d = _load_placed(state)
    if d is None or not _SHA_KEY.match(sha):
        return "placed_record_skipped"
    d[sha] = {"placed_at": int(now), "used_at": int(now)}
    _save_placed(state, d)
    return "placed_recorded"


def touch_used(state: Path, shas: List[Optional[str]], now: float) -> None:
    """A verified start or an accepted renewal: used_at for each sha already in placed.json. A reuse of a copy this
    launcher did not place adds nothing."""
    d = _load_placed(state)
    if not d:
        return
    changed = False
    for sha in shas:
        if sha and sha in d and _SHA_KEY.match(sha) and _entry_times(d[sha]) is not None:
            d[sha] = {**d[sha], "used_at": int(now)}
            changed = True
    if changed:
        _save_placed(state, d)


def prune_placed(state: Path, models: Path, now: float, *, after_s: int, protect: Any = (),
                 enough: Optional[Callable[[], bool]] = None, root_uid: Optional[int] = None) -> List[str]:
    """Delete placed copies THIS launcher recorded and nothing else. A candidate needs ALL of: its sha in placed.json
    (a well-formed key and entry), not in `protect`, used_at at least `after_s` ago, and on disk a regular, root-owned,
    one-link file named <sha>.gguf, unlinked by name through a directory fd opened O_DIRECTORY|O_NOFOLLOW (a symlink
    named like a sha is never followed). Oldest used_at first; stops once `enough()` holds. A failed unlink is logged
    as a code and the sha stays. Returns the shas removed."""
    d = _load_placed(state)
    if not d:
        return []
    root_uid = _SLN.ROOT_UID if root_uid is None else root_uid
    cands = []
    for sha, v in d.items():
        t = _entry_times(v) if isinstance(sha, str) and _SHA_KEY.match(sha) else None
        if t is None or sha in protect or now - t["used_at"] < after_s:
            continue
        cands.append((t["used_at"], sha))
    if not cands:
        return []
    try:
        dfd = os.open(str(models), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        print("serve_launch: prune_models_dir_unreadable")
        return []
    removed: List[str] = []
    try:
        for _, sha in sorted(cands):
            if enough is not None and enough():
                break
            name = f"{sha}.gguf"
            try:
                st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
            except FileNotFoundError:
                removed.append(sha)                           # already gone: the record is stale, drop it
                continue
            except OSError:
                print("serve_launch: prune_stat_failed")
                continue
            if not stat.S_ISREG(st.st_mode) or st.st_uid != root_uid or st.st_nlink != 1:
                continue                                      # not what we placed: never touched, record kept
            try:
                os.unlink(name, dir_fd=dfd)
            except OSError:
                print("serve_launch: prune_unlink_failed")
                continue
            removed.append(sha)
    finally:
        os.close(dfd)
    if removed:
        for sha in removed:
            d.pop(sha, None)
        _save_placed(state, d)
    return removed


def _protected(state: Path, req_shas: Any = ()) -> Optional[set]:
    """The shas a prune must not touch: the running plan's model/draft, this request's, and a parked START's. None =
    cannot tell (a record names a running plan without its fields) -> no prune (fail closed)."""
    keep = {x for x in req_shas if x}
    run = _read_json(state / "running.json")
    if run.get("plan_id"):
        f = run.get("fields")
        if not isinstance(f, dict):
            return None
        keep |= {f.get("model_sha"), f.get("draft_sha")} - {None}
    parked = _read_json(state / "pending.json")
    pl = parked.get("plan") if isinstance(parked.get("plan"), dict) else {}
    keep |= {pl.get("model_sha"), pl.get("draft_sha")} - {None}
    return keep


# OS-UPDATE-RESTARTS-AGENT (design Rev 3): once an hour, while the chat server runs, the launcher looks at its maps for a
# replaced library and writes the answer into its own libs.json (pid, stale, at). Never raises: a read problem is one word.
LIBS_FILE = "libs.json"
LIBS_STAMP = "libs.stamp"
LIBS_EVERY_S = 3600


def _read_maps(pid: int) -> str:
    return Path(f"/proc/{pid}/maps").read_text(encoding="utf-8", errors="replace")


def _running_chat_pid(state: Path, runner: Callable[..., Any] = subprocess.run) -> Optional[int]:
    """The MainPID of the chat unit that running.json names; None when none runs (or it cannot be asked)."""
    rec = _read_json(state / "running.json")
    unit = rec.get("unit") if rec.get("plan_id") else None
    if unit not in (UNIT, UNIT_NODRAFT):
        return None
    r = runner(["systemctl", "show", "-p", "MainPID", "--value", f"{unit}.service"], capture_output=True,
               text=True, timeout=20, env=_ENV)
    try:
        pid = int((r.stdout or "").strip())
    except ValueError:
        return None
    return pid or None


def maybe_look_at_libs(state: Path, now: float, pid: Any, *,
                       read_maps: Callable[[int], str] = _read_maps) -> Optional[bool]:
    """Once an hour. `pid` is a number or a callable that asks for it: it is asked only when the hour is due (auditor-3
    22:58:18Z). Nothing running (no pid, or 0): stale false, pid 0, nothing read. Returns the sign, or None when it did not
    look (within the hour, or a read problem: one word on the log, no libs.json; the stamp is still written, so the next
    try is in an hour). There is NO guard "only if the file at that path exists anew": a new version often has a new file
    name (libstdc++.so.6.0.33 becomes .34), and such a guard would miss exactly that; the one restart in 24 hours is the
    guard against restarting for ever (auditor MAIN 22:57:12Z, auditor-3 22:58:18Z)."""
    try:
        try:
            last = float((state / LIBS_STAMP).read_text(encoding="ascii").strip())
        except (OSError, ValueError):
            last = None
        if last is not None and 0 <= now - last < LIBS_EVERY_S:
            return None
        if callable(pid):
            pid = pid()
        if not pid:
            stale, shown = False, 0
        else:
            stale, shown = stale_library_loaded(read_maps(pid)), int(pid)
        state.mkdir(mode=0o755, parents=True, exist_ok=True)
        _write(state / LIBS_FILE, json.dumps({"pid": shown, "stale": stale, "at": int(now)}) + "\n", 0o644)
        _write(state / LIBS_STAMP, f"{int(now)}\n", 0o600)
        return stale
    except Exception as exc:                                   # noqa: BLE001
        print(f"serve_launch: libs_error {type(exc).__name__}")
        try:
            state.mkdir(mode=0o755, parents=True, exist_ok=True)
            _write(state / LIBS_STAMP, f"{int(now)}\n", 0o600)   # the next try is in an hour, not in 30 s
        except Exception:                                          # noqa: BLE001
            pass
        return None


def maybe_prune(state: Path, models: Path, now: float, units: Path, unit_active: Callable[[str], bool]) -> List[str]:
    """The periodic pass, at most once per PRUNE_EVERY_S, run ONLY from run() (D-1): one launcher instance at a time
    (a oneshot), so it never interleaves with a placement or a start. No prune while a serve split unit may be using
    a placed file. Never raises: a prune problem must not stop the launcher."""
    try:
        try:
            last = float((state / PRUNE_STAMP).read_text(encoding="ascii").strip())
        except (OSError, ValueError):
            last = None
        if last is not None and 0 <= now - last < PRUNE_EVERY_S:
            return []
        if _split_serve_active(units, unit_active) or _serve_active_untracked(state, unit_active):
            return []
        keep = _protected(state)
        if keep is None:
            return []
        out = prune_placed(state, models, now, after_s=PRUNE_AFTER_S, protect=keep)
        state.mkdir(mode=0o755, parents=True, exist_ok=True)
        _write(state / PRUNE_STAMP, f"{int(now)}\n", 0o600)
        return out
    except Exception as exc:                                   # noqa: BLE001
        print(f"serve_launch: prune_error {type(exc).__name__}")
        return []


def env_text(model: Path, draft: Optional[Path], plan: Dict[str, Any], hs: Dict[str, Any], model_sha: str,
             draft_sha: Optional[str]) -> str:
    """The unit's env file. No draft -> NO draft key at all (the no-draft unit's G0 profile refuses any)."""
    d = (f"DRAFT_MODEL={draft}\nDRAFT_SHA_PIN={draft_sha}\nDRAFT_N_MAX=8\n" if draft_sha is not None else "")
    return (f"MODEL={model}\nMODEL_SHA_PIN={model_sha}\n{d}THREADS={hs['threads']}\nCTX={plan['ctx']}\n"
            f"SLOTS={plan['slots']}\nREPACK_FLAG={hs['repack_flag']}\n")


def unit_for(plan: Dict[str, Any]) -> str:
    """The unit comes from the SIGNED plan only: a draft_sha -> the draft unit, null -> the no-draft unit."""
    return UNIT if plan["draft_sha"] is not None else UNIT_NODRAFT


# RENEW-1 (2026-11-02, auditor 18:53:02Z + 18:53:23Z): a renewal of the RUNNING plan with EVERY signed field equal keeps
# the unit running. Any difference = a normal start (restart).
RENEW_FIELDS = ("node_id", "model_sha", "draft_sha", "ctx", "slots")


def renew_fields(plan: Dict[str, Any]) -> Dict[str, Any]:
    return {k: plan.get(k) for k in RENEW_FIELDS}


class _NoNonces:
    """The renewal PRE-check must not consume the nonce (a refused renewal falls back to a normal start of the same
    plan, which must still verify); the real store is used once the renewal is accepted."""

    def seen(self, nonce: str, now: float) -> bool:
        return False

    def remember(self, nonce: str, expires_at: int, now: float) -> None:
        return None


def _kept_lines(path: Path) -> Optional[List[str]]:
    """RN-4 (auditor 19:05:27Z): EVERY [Service] line of the running unit's drop-in except RuntimeMaxSec, byte-for-byte
    (MemoryMax / CPUQuota as set at the start, never recomputed: free memory is low once the model is loaded; plus any
    other cap a later head adds, e.g. IO-CAP or OOMScoreAdjust). None when the drop-in is unreadable or lacks its
    MemoryMax / CPUQuota (then the renewal is refused and the duty starts the plan normally)."""
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    kept = [l for l in lines if l and not l.startswith("#") and l != "[Service]" and not l.startswith("RuntimeMaxSec=")]
    keys = {l.partition("=")[0] for l in kept}
    if not {"MemoryMax", "CPUQuota"} <= keys or any("=" not in l for l in kept):
        return None
    return kept


def _active_enter_mono_s(unit: str) -> Optional[float]:
    """The unit's ActiveEnterTimestampMonotonic in seconds (RuntimeMaxSec counts from it), or None."""
    r = subprocess.run(["systemctl", "show", "-p", "ActiveEnterTimestampMonotonic", "--value", f"{unit}.service"],
                       env=_ENV, timeout=30, check=False, capture_output=True, encoding="utf-8")
    try:
        v = int((r.stdout or "").strip() or 0)
    except ValueError:
        return None
    return v / 1e6 if v > 0 else None


# MH-4 (auditor 2026-11-02 17:13:50Z, option (iii) accepted 19:12:27Z): if the owner's processes grow after the start,
# the kernel's OOM killer takes llama-server FIRST, never the owner's work. Written by this ROOT launcher only.
OOM_SCORE_ADJUST = 900


def dropin_text(plan_id: str, hs: Dict[str, Any], remaining_s: int) -> str:
    return (f"# serve plan {plan_id} (written by meshembed_node.serve_launch)\n[Service]\n"
            f"MemoryMax={hs['memory_max_mb']}M\nCPUQuota={hs['cpu_quota_pct']}%\nOOMScoreAdjust={OOM_SCORE_ADJUST}\n"
            f"RuntimeMaxSec={remaining_s}\n")


def _write_nf(path: Path, text: str, mode: int, gid: Optional[int] = None) -> None:
    """CD-1 (auditor 2026-10-27 20:08Z): like split_launch._write, but the temp file is created O_EXCL|O_NOFOLLOW
    (a planted symlink or file at the temp name is removed, never followed), then renamed over `path`."""
    tmp = path.with_name(path.name + ".tmp")
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        os.write(fd, text.encode("utf-8"))
        os.fchmod(fd, mode)
        if gid is not None:
            os.fchown(fd, _SLN.ROOT_UID, gid)
    finally:
        os.close(fd)
    os.replace(tmp, path)


def limits_reconcile_via_unit(unit: str, dropin: Path, text: str, *, units: Path = UNITS,
                              result: Optional[Path] = None, start: Optional[Callable[[], Any]] = None) -> str:
    """IOB-1: start meshembed-limits-reconcile.service (a oneshot: systemctl start returns when the pass ended) and
    return its result, but only from a pass that READ the 20-owner.conf just written (IOB-1a: its sha256 in the
    result's sources). A start can join a pass that began before the write, so a mismatch starts once more (that
    pass has ended, so this is a fresh one); a second mismatch is "unbound". A host without the applier installed
    (no reconcile unit file) has nothing to reconcile: "not_installed". Errors propagate to the caller (IOB-1b)."""
    if not (units / f"{LIMITS_RECONCILE_UNIT}.service").exists():
        return "not_installed"
    result = result or LIMITS_RESULT
    start = start or (lambda: subprocess.run(["systemctl", "start", f"{LIMITS_RECONCILE_UNIT}.service"], env=_ENV,
                                             timeout=LIMITS_START_TIMEOUT_S, check=True, capture_output=True))
    want = hashlib.sha256(text.encode("utf-8")).hexdigest()
    for _ in range(2):
        start()
        r = _read_json(result)
        seen = ((r.get("sources") or {}).get(unit) or {}) if isinstance(r.get("sources"), dict) else {}
        if isinstance(seen, dict) and seen.get(str(dropin)) == want:
            return str(r.get("result") or "")
    return "unbound"


def _start_rate_ok(state: Path, now: float, interval_s: int) -> None:
    """SD-a: refuse a start within interval_s of the last verified start attempt (root 0600 stamp)."""
    try:
        last = float((state / "last-start").read_text(encoding="ascii").strip())
    except (OSError, ValueError):
        return
    if 0 <= now - last < interval_s:
        raise Refused("start_rate_limited")


def _start_stamp(state: Path, now: float) -> None:
    state.mkdir(mode=0o755, parents=True, exist_ok=True)
    _write(state / "last-start", f"{int(now)}\n", 0o600)


def run_once(request: Path, owner: str, *, state: Path = STATE_DIR, now: Optional[float] = None,
             etc: Path = ETC, models: Path = MODELS, units: Path = UNITS, systemctl: Optional[Callable] = None,
             nid: Optional[str] = None, settings: Optional[Dict[str, Any]] = None,
             trusted: Optional[Dict[str, str]] = None, gid_of: Optional[Callable[[str], int]] = None,
             pause_marker: Path = PAUSE_MARKER, start_interval_s: int = START_MIN_INTERVAL_S,
             req_obj: Optional[Dict[str, Any]] = None, unit_active: Optional[Callable[[str], bool]] = None,
             active_enter: Optional[Callable[[str], Optional[float]]] = None,
             mono_now: Optional[Callable[[], float]] = None,
             limits_reconcile: Optional[Callable[[], str]] = None) -> str:
    now = time.time() if now is None else now
    gid_of = gid_of or (lambda name: grp.getgrnam(name).gr_gid)
    systemctl = systemctl or (lambda *a: subprocess.run(["systemctl", *a], env=_ENV, timeout=120,
                                                        check=True, capture_output=True))
    pw = pwd.getpwnam(owner)
    req: Any = None
    try:
        req = read_request(request, pw.pw_uid) if req_obj is None else req_obj   # read_request truncates the file
        if req is None:
            return "no_request"
        if not isinstance(req, dict) or req.get("action") not in ("start", "stop", "renew"):
            raise Refused("request_action")
        if req["action"] == "stop":
            if set(req) != {"action", "reason"} or not isinstance(req["reason"], str) or not _REASON.match(req["reason"]):
                raise Refused("stop_reason")
            for u in (UNIT, UNIT_NODRAFT):                    # stop is honoured for either unit, no plan needed
                systemctl("stop", f"{u}.service")
            _set_running(state, None, None, now)
            code = f"stopped:{req['reason']}"
        elif req["action"] == "renew":
            code = _renew(req, state, now, etc=etc, units=units, systemctl=systemctl, nid=nid, trusted=trusted,
                          pause_marker=pause_marker, unit_active=unit_active or _unit_active,
                          active_enter=active_enter or _active_enter_mono_s, mono_now=mono_now or time.monotonic,
                          limits_reconcile=limits_reconcile)
        else:
            if set(req) != {"action", "plan"}:
                raise Refused("request_keys")
            if os.path.lexists(str(pause_marker)):           # SD-e3: a paused node never starts serving
                raise Refused("node_paused")
            # DS-1 (auditor 2026-11-02 21:13:50Z): a serve split coordinator or its probe owns serve.sock right now
            if _split_serve_active(units, unit_active or _unit_active):
                raise Refused("split_serve_active")
            _start_rate_ok(state, now, start_interval_s)     # SD-a: before any hashing or systemctl
            me = nid or node_id(NODE_ID_FILE)
            plan = SP.verify_serve_plan(req["plan"], me, now=now, trusted=trusted,
                                        nonces=NonceStore(state / "serve-plan-nonces.json"))
            _start_stamp(state, now)                         # a verified start attempt counts, whatever follows
            staging = Path(pw.pw_dir) / ".meshembed" / "serve-models"
            plan_shas = (plan["model_sha"], plan["draft_sha"])
            place_kw = {"on_installed": lambda sha: record_placed(state, sha, now),
                        "relieve": lambda need: _relieve(state, models, now, units, unit_active or _unit_active,
                                                         plan_shas, need)}
            model = place_model(plan["model_sha"], staging, pw.pw_uid, models, **place_kw)
            draft = place_model(plan["draft_sha"], staging, pw.pw_uid, models, **place_kw) if plan["draft_sha"] else None
            touch_used(state, list(plan_shas), now)           # P2: a verified start refreshes used_at (placed ones only)
            unit, other = unit_for(plan), (UNIT_NODRAFT if plan["draft_sha"] else UNIT)
            remaining = int(plan["expires_at"] - now)
            if remaining < MIN_REMAINING_S:
                raise Refused("plan_expires_too_soon")
            hs = settings or host_settings(physical_cores(), meminfo_mb())
            # 0640 root:mesh-serve: G0 runs AS mesh-serve and reads this file itself (auditor F1: 0600 root made
            # every start fail); same pattern as split_launch's stage.env / engine.env
            try:
                serve_gid = gid_of("mesh-serve")
            except KeyError:                                 # N-C61: no group = no kit, the same word as a missing folder
                raise Refused("io_error")
            _write_nf(etc / "serve.env", env_text(model, draft, plan, hs, plan["model_sha"], plan["draft_sha"]), 0o640,
                      serve_gid)
            d = units / f"{unit}.service.d"
            d.mkdir(mode=0o755, exist_ok=True)
            owner_text = dropin_text(plan["plan_id"], hs, remaining)
            _write_nf(d / "20-owner.conf", owner_text, 0o644)   # never 10-node.conf
            # IO-CAP (auditor IC-1): the limits applier's runtime properties were computed against the OLD
            # 20-owner.conf; re-apply them against the new one BEFORE the restart, or a stale runtime value could
            # loosen this plan's host bound. A failed reconcile refuses the start rather than loosen (IOB-1b: a
            # timeout or an OS error is a failure too, never a crash of this run).
            if limits_reconcile is None:
                limits_reconcile = lambda: limits_reconcile_via_unit(unit, d / "20-owner.conf", owner_text,  # noqa: E731
                                                                     units=units)
            rec = _limits_reconcile_once(limits_reconcile)
            if rec not in LIMITS_OK:
                # LIMITS-RETRY (auditor-3 15:54:29Z): the one refusal that can heal by itself is asked once more after
                # LIMITS_RETRY_S. Nothing else is retried: the plan's nonce was taken above, and a repeat is not a start.
                time.sleep(LIMITS_RETRY_S)
                rec = _limits_reconcile_once(limits_reconcile)
            if rec not in LIMITS_OK:
                raise Refused("limits_reconcile_failed")
            systemctl("stop", f"{other}.service")             # never both: one socket, one server
            systemctl("daemon-reload")
            # LAUNCH-1 (2026-11-02, 187): never WAIT for the unit's start. Its ExecStartPre G2 re-hashes the whole model
            # (18.5 GB for the 30B: minutes under I/O pressure); a blocking restart hit the 120 s subprocess timeout,
            # the launcher died before recording the plan, and the plan could never become ready (F-3c). The record is
            # written only HERE, after every check above passed (LA-1), and cleared if the start cannot be queued.
            # The duty's health check and the backend's load deadline cover a slow start.
            try:
                _set_running(state, plan["plan_id"], unit, now, renew_fields(plan))
                systemctl("restart", "--no-block", f"{unit}.service")
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                _set_running(state, None, None, now)
                raise
            except OSError:
                # N-C61 (auditor-3): an OS error (no systemctl, a write that fails) is a refusal word with the plan's id
                # in result.json, like the limits applier's refused:io_error, never a traceback out of run().
                try:
                    _set_running(state, None, None, now)
                except OSError:
                    pass                                   # the record could not be cleared either; the word still stands
                raise Refused("io_error")
            code = f"started:{plan['plan_id']}"
    except (Refused, PlanRejected) as exc:
        code = f"refused:{exc}"
    except subprocess.SubprocessError:                       # CalledProcessError, TimeoutExpired (IOB-1b)
        code = "systemctl_failed"
    except OSError:
        # N-C61 (auditor-3 00:17:01Z): a start with a missing kit folder (etc, models, units) is a refusal word with
        # the plan's id, never a traceback. Only a START becomes a word: a stop or renew error stays an error (a server
        # may be running on), and the running record is NOT touched here (the inner handler clears it for its restart).
        if not (isinstance(req, dict) and req.get("action") == "start"):
            raise
        code = "refused:io_error"
    state.mkdir(mode=0o755, parents=True, exist_ok=True)
    if code == RATE_LIMITED:
        # R1: the request file is already truncated; keep the START (root-only) for the next run instead of losing it
        _write_nf(state / "pending.json", json.dumps(req, sort_keys=True), 0o600)
    else:
        try:
            os.unlink(state / "pending.json")               # any newer request handled supersedes a parked START
        except FileNotFoundError:
            pass
    # REFUSE-REPORT (orchestrator 15:36Z, auditor-3 15:26:13Z): the duty matches a refusal to ITS plan by this id; the
    # id is read from the request only as a label (the launcher verifies the plan itself before any start)
    doc: Dict[str, Any] = {"result": code, "at": int(now)}
    pid = _request_plan_id(req)
    if pid:
        doc["plan_id"] = pid
    _write(state / "result.json", json.dumps(doc, sort_keys=True), 0o644)
    return code


def _request_plan_id(req: Any) -> Optional[str]:
    """The label for result.json: only when it has the form the plan verifier itself accepts (SP._ID, whole string).
    The request file belongs to the service user, so a label of any other form is left out (no id = nothing reported)."""
    env = req.get("plan") if isinstance(req, dict) else None          # the signed envelope {"plan": body, "sig", "kid"}
    body = env.get("plan") if isinstance(env, dict) else None
    pid = body.get("plan_id") if isinstance(body, dict) else None
    return pid if isinstance(pid, str) and SP._ID.fullmatch(pid) else None


# --- F-3 (E3a-1 finding 2026-10-28; auditor design GO 16:26Z with R1-R3, P-1..P-3) ----------------------------------
# A request written while a run is in progress used to be LOST: the .path unit drops PathModified events while the
# oneshot service is active, so a STOP never ran and a revoked plan's unit kept serving. read_request truncates what
# it reads, so an EMPTY request file means "nothing pending": every run now loops until it is empty, a timer re-runs
# it every 30 s as a safety net, a rate-limited START is parked root-side (pending.json) instead of being lost, and
# running.json is the launcher's own record of which plan it started (result.json is overwritten by every run).

def _read_json(path: Path) -> Dict[str, Any]:
    try:
        d = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return d if isinstance(d, dict) else {}


def _set_running(state: Path, plan_id: Optional[str], unit: Optional[str], now: float,
                 fields: Optional[Dict[str, Any]] = None) -> None:
    """R2/P-1: written ONLY after a successful start (the plan), a renewal (RENEW-1) or a stop (null); 0644 so the
    daemon can read it. `fields` = the started plan's signed RENEW_FIELDS (content-free: ids, shas, sizes)."""
    state.mkdir(mode=0o755, parents=True, exist_ok=True)
    _write_nf(state / "running.json", json.dumps({"plan_id": plan_id, "unit": unit, "at": int(now), "fields": fields},
                                                 sort_keys=True), 0o644)


def _renew(req: Dict[str, Any], state: Path, now: float, *, etc: Path, units: Path, systemctl: Callable,
           nid: Optional[str], trusted: Optional[Dict[str, str]], pause_marker: Path,
           unit_active: Callable[[str], bool], active_enter: Callable[[str], Optional[float]],
           mono_now: Callable[[], float], limits_reconcile: Optional[Callable[[], str]] = None) -> str:
    """RENEW-1: keep the RUNNING unit for a renewed plan whose every signed field equals the running one's.
    1. a pre-check that consumes NO nonce: signature, schema, for this node, not expired; the fields, the unit and the
       running record must match, the unit must be running, and its drop-in must exist (else Refused: the duty then
       sends a normal START of the same plan, which still verifies);
    2. the FULL verification with the root nonce store (a new nonce, never replayed);
    3. the drop-in keeps EVERY line but RuntimeMaxSec byte-for-byte (RN-4) and gets RuntimeMaxSec = the new expiry
       measured from the unit's activation; daemon-reload, NO restart; the running record switches to the new plan;
    4. RN-4 x IC-1 (auditor 2026-11-02 19:05:27Z): the limits reconcile against the NEW drop-in, as at a start. A failed
       reconcile restores the old drop-in byte-for-byte, daemon-reloads, reconciles once more on the restored text
       (CD-1a, best effort, logged) and refuses (renewal_limits_failed): the unit keeps the old plan's record and
       RuntimeMaxSec, so a renewal never loosens the owner's caps."""
    if set(req) != {"action", "plan"}:
        raise Refused("request_keys")
    if os.path.lexists(str(pause_marker)):
        raise Refused("node_paused")
    me = nid or node_id(NODE_ID_FILE)
    pre = SP.verify_serve_plan(req["plan"], me, now=now, trusted=trusted, nonces=_NoNonces())
    run = _read_json(state / "running.json")
    unit = unit_for(pre)
    if not run.get("plan_id") or run.get("plan_id") == pre["plan_id"] or run.get("unit") != unit \
            or run.get("fields") != renew_fields(pre):
        raise Refused("renewal_differs")
    if not unit_active(unit):
        raise Refused("renewal_unit_not_running")
    remaining = int(pre["expires_at"] - now)
    if remaining < MIN_REMAINING_S:
        raise Refused("plan_expires_too_soon")
    drop = units / f"{unit}.service.d" / "20-owner.conf"
    kept = _kept_lines(drop)
    if kept is None:
        raise Refused("renewal_no_dropin")
    enter = active_enter(unit)
    if enter is None:
        raise Refused("renewal_no_active_time")
    plan = SP.verify_serve_plan(req["plan"], me, now=now, trusted=trusted,
                                nonces=NonceStore(state / "serve-plan-nonces.json"))      # consumes the nonce
    runtime = int(remaining + max(0.0, mono_now() - enter))
    old_text = drop.read_text(encoding="utf-8")
    new_text = (f"# serve plan {plan['plan_id']} (renewal of {run['plan_id']}, written by meshembed_node.serve_launch)\n"
                "[Service]\n" + "".join(l + "\n" for l in kept) + f"RuntimeMaxSec={runtime}\n")
    _write_nf(drop, new_text, 0o644)
    systemctl("daemon-reload")
    if limits_reconcile is None:
        # bound to the drop-in's text AT THE CALL: the new text first, the restored one on the CD-1a pass
        limits_reconcile = lambda: limits_reconcile_via_unit(unit, drop, drop.read_text(encoding="utf-8"),  # noqa: E731
                                                             units=units)
    try:
        rec = limits_reconcile()
    except (subprocess.SubprocessError, OSError):
        rec = "start_failed"
    if rec not in LIMITS_OK:
        _write_nf(drop, old_text, 0o644)
        systemctl("daemon-reload")
        # CD-1a (auditor 2026-11-03 14:55:22Z): the applier writes 99-limits.conf FIRST (IC-2), so a pass that failed
        # after it may have written it from the new text; one more pass on the restored drop-in, best effort, logged
        try:
            again = limits_reconcile()
        except (subprocess.SubprocessError, OSError):
            again = "start_failed"
        print(f"serve_launch: renewal_limits_failed {rec}; reconcile on the restored drop-in: {again}")
        raise Refused("renewal_limits_failed")
    _set_running(state, plan["plan_id"], unit, now, renew_fields(plan))
    touch_used(state, [plan["model_sha"], plan["draft_sha"]], now)    # P2: an accepted renewal refreshes used_at
    return f"renewed:{plan['plan_id']}"


def _serve_active_untracked(state: Path, active: Callable[[str], bool]) -> bool:
    """A serve unit is active/activating but running.json names no plan: we cannot tell which files it uses, so the
    prune stands down (fail closed). Also true when the check itself fails."""
    if _read_json(state / "running.json").get("plan_id"):
        return False
    for u in (UNIT, UNIT_NODRAFT):
        try:
            if active(u):
                return True
        except (OSError, subprocess.SubprocessError):
            return True
    return False


def _relieve(state: Path, models: Path, now: float, units: Path, active: Callable[[str], bool],
             req_shas: Any, need_free_bytes: int) -> None:
    """P2 pressure path: G2 would refuse, so first remove copies this launcher placed that have been unused for
    PRESSURE_AFTER_S (oldest first) until the free space reaches `need_free_bytes`. Same candidate rules as the
    periodic pass, never the request's own shas, never while a serve split unit may use a file; any doubt = no prune."""
    try:
        if _split_serve_active(units, active) or _serve_active_untracked(state, active):
            return
        keep = _protected(state, req_shas)
        if keep is None:
            return
        prune_placed(state, models, now, after_s=PRESSURE_AFTER_S, protect=keep,
                     enough=lambda: _free_bytes(models) >= need_free_bytes)
    except Exception as exc:                                   # noqa: BLE001
        print(f"serve_launch: prune_error {type(exc).__name__}")


def _split_serve_active(units: Path, active: Callable[[str], bool]) -> bool:
    """DS-1: a serve split unit INSTALLED here (the R3 kit) is active or starting. Cannot tell = active (fail closed:
    the whole-model start waits; it never kills a split coordinator through the Conflicts= of serve-coord)."""
    for u in SPLIT_SERVE_UNITS:
        if not (units / f"{u}.service").exists():
            continue
        try:
            if active(u):
                return True
        except (OSError, subprocess.SubprocessError):
            return True
    return False


def _unit_active(unit: str) -> bool:
    """Running for P-2: active, activating or reloading (LAUNCH-1: a --no-block start sits in "activating" while its
    ExecStartPre hashes the model), OR a job queued or running for the unit (LAUNCH-RACE: a --no-block start is queued
    before systemd shows it as activating; an older server may still be ending, "deactivating", while the new start
    waits). One call: ActiveState and Job together. An answer that cannot be read counts as running: not known is not
    gone (the record stays)."""
    try:
        r = subprocess.run(["systemctl", "show", "-p", "ActiveState", "-p", "Job", f"{unit}.service"], env=_ENV,
                           timeout=30, check=False, capture_output=True, encoding="utf-8")
    except (OSError, subprocess.SubprocessError):
        return True
    if r.returncode != 0:
        return True
    props = dict(ln.split("=", 1) for ln in (r.stdout or "").splitlines() if "=" in ln)
    state = props.get("ActiveState")
    if state is None:
        return True
    job = props.get("Job", "").strip()
    queued = job not in ("", "0")
    return state in ("active", "activating", "reloading") or queued


def run(request: Path, owner: str, *, state: Path = STATE_DIR, max_rounds: int = MAX_ROUNDS,
        unit_active: Optional[Callable[[str], bool]] = None, now: Optional[float] = None, **kw) -> str:
    """F-3a: handle requests until the request file is empty (at most max_rounds), then a parked START (R1). An empty
    file with nothing parked is a no-op: no systemctl call that changes anything, no write (P-3)."""
    unit_active = unit_active or _unit_active
    last = "no_request"                                      # the result of the last request actually handled
    for _ in range(max_rounds):
        code = run_once(request, owner, state=state, now=now, **kw)
        if code == "no_request":
            parked = _read_json(state / "pending.json")
            if not parked:
                break
            code = run_once(request, owner, state=state, now=now, req_obj=parked, **kw)
        last = code
        if code == RATE_LIMITED:
            break                                            # parked again; the timer retries after the 60 s
    # P-2: running.json records what the launcher did, not the unit's later fate (RuntimeMaxSec, BindsTo). A plan
    # whose unit is no longer active is cleared here; only a read (is-active) unless it changes something.
    # LAUNCH-RACE: no age rule. A queued or stopping job counts as running (_unit_active), so a record is cleared only
    # when systemd says the unit is neither running, starting, reloading nor has a job queued.
    rec = _read_json(state / "running.json")
    t_now = time.time() if now is None else now
    if (rec.get("plan_id") and rec.get("unit") in (UNIT, UNIT_NODRAFT)
            and not unit_active(rec["unit"])):
        _set_running(state, None, None, t_now)
    # SERVE-DISK-1 D-1: the prune runs ONLY here (one oneshot instance at a time), after the requests are handled
    maybe_prune(state, kw.get("models", MODELS), time.time() if now is None else now, kw.get("units", UNITS), unit_active)
    # OS-UPDATE-RESTARTS-AGENT: the hourly look at the chat server's libraries, after the prune (never raises)
    try:
        maybe_look_at_libs(state, time.time() if now is None else now, lambda: _running_chat_pid(state))
    except Exception as exc:                                   # noqa: BLE001
        print(f"serve_launch: libs_error {type(exc).__name__}")
    return last


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="meshembed_node.serve_launch")
    ap.add_argument("--request", required=True)
    ap.add_argument("--owner", required=True)
    a = ap.parse_args(argv)
    if os.geteuid() != 0:
        print("serve_launch: must run as root (meshembed-serve-launch.service)")
        return 2
    from .path_heal import drift
    bad = drift()                                        # HT-5 at start (auditor 2026-11-03 14:06:46Z), before systemctl
    if bad:
        print(f"serve_launch: refused venv_drift {bad}")
        return 3
    print(f"serve_launch: {run(Path(a.request), a.owner)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
