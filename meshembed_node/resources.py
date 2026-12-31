"""The lend envelope, enforced on the machine rather than promised.

docs/NODE_RESOURCE_CAP.md. Until now `resource_limits` was two things: a
reactive back-off (`pause_when_busy`, stop pulling while the owner is busy)
and an in-flight cap. Neither bounds how much of the machine a single encode
takes: a 16-core laptop lending "20%" would still put every core to work for
the duration of a chunk, which is what an office user notices and what makes
a lend schedule a promise rather than a control.

This module applies the ceiling the owner set:

- **CPU**: the process is confined to N cores. N comes from `max_cpu_pct` or
  `max_cpu_cores`, whichever the owner set (percentage first). It is applied
  three ways, because one alone is not enough:
    * thread pools (`OMP_NUM_THREADS`, `MKL_NUM_THREADS`, `torch.set_num_threads`)
      so the maths libraries do not spawn a thread per core;
    * CPU affinity where the platform has it (Linux, Windows), so even
      threads we do not control cannot spill onto the owner's cores;
    * process priority, so the owner's work always preempts ours.
- **RAM**: a ceiling that DEGRADES rather than kills. When the process is at
  or above `max_ram_gb`, the daemon stops pulling new work and says so. A
  hard `RLIMIT_AS` is deliberately not used: it would abort the process
  mid-chunk, losing a customer's work to protect a limit that a pause
  satisfies just as well.

Everything here is best-effort by design. A machine that cannot report its
own CPU count, or a platform without affinity, must not stop the node from
working -- it simply gets the weaker forms of the same cap, and says which.
"""
from __future__ import annotations

import logging
import math
import os
from typing import Any, Dict, Optional, Tuple

log = logging.getLogger("meshembed.resources")

# Set once, before torch is imported, and re-applied when the cap changes.
_APPLIED: Optional[Tuple] = None


def cores_allowed(limits: Optional[Dict[str, Any]], total_cores: int) -> Optional[int]:
    """How many cores this node may use, or None for "no ceiling set".

    `max_cpu_pct` wins over `max_cpu_cores` because a percentage is what a
    fleet-wide policy can express; both are clamped to at least one core, as
    zero would mean a node that can never work but still polls.
    """
    if not limits:
        return None
    pct = limits.get("max_cpu_pct")
    if pct is not None:
        try:
            pct = float(pct)
        except (TypeError, ValueError):
            return None
        if pct <= 0 or pct >= 100:
            return None                       # 100% or nonsense: no ceiling
        return max(1, int(math.floor(total_cores * pct / 100.0)))
    n = limits.get("max_cpu_cores")
    if n is None:
        return None
    try:
        n = int(n)
    except (TypeError, ValueError):
        return None
    return max(1, min(n, total_cores)) if n > 0 else None


def apply_cpu_cap(limits: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Confine this process to the owner's share of the CPU. Returns what was
    actually applied, so the caller can log the truth rather than the wish."""
    global _APPLIED
    try:
        import psutil
        total = psutil.cpu_count() or os.cpu_count() or 1
    except Exception:
        psutil = None                          # type: ignore
        total = os.cpu_count() or 1

    n = cores_allowed(limits, total)
    applied: Dict[str, Any] = {"total_cores": total, "cores": n, "threads": False,
                               "affinity": False, "priority": False}
    if n is None or n >= total:
        _APPLIED = None
        return applied

    # 1. Thread pools. Must be set before torch/numpy build theirs; on a change
    #    at runtime torch.set_num_threads still takes effect for later work.
    for var in ("OMP_NUM_THREADS", "MKL_NUM_THREADS", "OPENBLAS_NUM_THREADS",
                "NUMEXPR_NUM_THREADS", "TOKENIZERS_PARALLELISM"):
        os.environ[var] = "false" if var == "TOKENIZERS_PARALLELISM" else str(n)
    applied["threads"] = True
    try:
        import torch
        torch.set_num_threads(n)
        try:
            torch.set_num_interop_threads(1)   # raises once threads are started
        except Exception:
            pass
    except Exception:
        pass                                   # torch not loaded yet: env vars carry it

    # 2. Affinity: the only form that binds threads we did not spawn.
    if psutil is not None:
        try:
            proc = psutil.Process()
            proc.cpu_affinity(list(range(n)))
            applied["affinity"] = True
        except (AttributeError, NotImplementedError, OSError):
            pass                               # macOS has no affinity; not a failure
        # 3. Priority: the owner's work preempts ours whatever the core count.
        try:
            proc.nice(10 if os.name != "nt" else psutil.BELOW_NORMAL_PRIORITY_CLASS)
            applied["priority"] = True
        except Exception:
            pass

    if _APPLIED != (n, applied["affinity"]):
        log.info(
            "CPU cap applied: %d of %d cores (threads=%s affinity=%s priority=%s)",
            n, total, applied["threads"], applied["affinity"], applied["priority"],
        )
        _APPLIED = (n, applied["affinity"])
    return applied


# ── power: the guard that keeps a laptop fleet installed ───────────────────
#
# A laptop is not a small desktop. Four cores at 100% draw two to three times
# idle, so an unnoticed hour of inference is a visibly flat battery, and the
# fan makes it audible. Neither is a policy problem; both are the reason a
# node gets uninstalled, and an uninstalled node is worth less than a slow
# one.
#
# `_is_laptop()` already existed in worker.py and was only ever filed as
# hardware inventory. This acts on it.
#
# The rule is deliberately blunt: on battery, do not take work. Not "reduce
# the cap" -- a laptop's owner does not care that we were only using two
# cores while their battery emptied. Plugged in, a laptop is an ordinary
# node and the usual envelope applies.

DEFAULT_MIN_BATTERY_PCT = 20.0


def _battery():
    try:
        import psutil
        return psutil.sensors_battery()
    except Exception:                              # no battery, no psutil, VM
        return None


def power_block_reason(limits: Optional[Dict[str, Any]] = None) -> Optional[str]:
    """Why this machine should not take work right now, on power grounds.

    Returns None when it is fine to work. A desktop (no battery) is always
    fine -- the check costs one syscall and answers None immediately.

    Two states block:
      * `on_battery`  -- unplugged. Never work on battery, at any cap.
      * `battery_low` -- plugged in but still under the floor, so the machine
        is charging from flat. Taking cores from a laptop that is trying to
        recover is the same insult more slowly.

    The floor is `min_battery_pct` in the operator's limits, else 20%.
    Opt out entirely with `ignore_battery: true` -- a docked machine that
    reports a battery it never runs on.
    """
    if limits and limits.get("ignore_battery"):
        return None
    b = _battery()
    if b is None:
        return None                                # desktop / server / VM
    try:
        if not b.power_plugged:
            return "on_battery"
        floor = float((limits or {}).get("min_battery_pct", DEFAULT_MIN_BATTERY_PCT))
        if b.percent is not None and float(b.percent) < floor:
            return "battery_low"
    except Exception:
        return None                                # never block on a bad reading
    return None


# ── the human, not the load ─────────────────────────────────────────────────
#
# `pause_when_busy` measures LOAD, and load cannot tell "backup running, owner
# at lunch" (run) from "owner compiling" (yield). The signal that can is
# seconds since the last keyboard or mouse input. Best-effort per platform;
# None when unknowable (a headless box, no display, no tool), in which case
# the load rule stands alone as before.

DEFAULT_IDLE_OVERRIDE_S = 600.0


def human_idle_seconds() -> Optional[float]:
    """Seconds since the last user input, or None when it cannot be known."""
    import platform, subprocess
    system = platform.system()
    try:
        if system == "Windows":
            import ctypes
            # A service runs in session 0, where GetLastInputInfo sees no user
            # at all: idle would read as "forever" and every machine would
            # look away. Only a process in the user's interactive session
            # (today's scheduled task) can know. Unknown is never away.
            sid = ctypes.c_ulong(0)
            if ctypes.windll.kernel32.ProcessIdToSessionId(
                    ctypes.windll.kernel32.GetCurrentProcessId(), ctypes.byref(sid)) \
                    and sid.value == 0:
                return None
            class LASTINPUTINFO(ctypes.Structure):
                _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint)]
            lii = LASTINPUTINFO(); lii.cbSize = ctypes.sizeof(LASTINPUTINFO)
            if ctypes.windll.user32.GetLastInputInfo(ctypes.byref(lii)):
                return max(0.0, (ctypes.windll.kernel32.GetTickCount() - lii.dwTime) / 1000.0)
            return None
        if system == "Darwin":
            out = subprocess.run(["ioreg", "-c", "IOHIDSystem", "-d", "4"], capture_output=True, text=True, timeout=3).stdout
            for line in out.splitlines():
                if "HIDIdleTime" in line:
                    return float(line.split("=")[-1].strip()) / 1e9
            return None
        # Linux: xprintidle where a display exists; otherwise unknowable.
        if os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"):
            out = subprocess.run(["xprintidle"], capture_output=True, text=True, timeout=3)
            if out.returncode == 0 and out.stdout.strip().isdigit():
                return float(out.stdout.strip()) / 1000.0
        return None
    except Exception:
        return None


def human_is_away(limits: Optional[Dict[str, Any]], idle: Optional[float] = None) -> bool:
    """True when nobody has touched the machine for `idle_override_s`
    (default 600). Unknown idle time is NOT "away": the override must never
    fire on a machine that cannot measure it."""
    secs = human_idle_seconds() if idle is None else idle
    if secs is None:
        return False
    limit = float((limits or {}).get("idle_override_s", DEFAULT_IDLE_OVERRIDE_S))
    return secs >= limit


# ── only when idle (design B2 step 2) ───────────────────────────────────────
#
# The owner's choice "work only while nobody is using this machine". Unlike the
# idle OVERRIDE above (which only RELAXES the load back-off), this is a gate:
# no work is pulled until nobody has touched the machine for `idle_after_s`.
# Unknown idle time is never "away", so a machine that cannot measure it does
# not work at all in this mode -- which is why the backend refuses to set the
# mode on a node that reports idle_measurable = false.

DEFAULT_IDLE_AFTER_S = 600.0
MIN_IDLE_AFTER_S = 120.0


def idle_only_block(limits: Optional[Dict[str, Any]],
                    idle: Optional[float] = None) -> Optional[str]:
    """None when work may be pulled; otherwise the reason it may not:
    "owner_active" (input within idle_after_s) or "idle_unknown"."""
    if not limits or not limits.get("run_only_when_idle"):
        return None
    secs = human_idle_seconds() if idle is None else idle
    if secs is None:
        return "idle_unknown"
    try:
        after = float(limits.get("idle_after_s") or DEFAULT_IDLE_AFTER_S)
    except (TypeError, ValueError):
        after = DEFAULT_IDLE_AFTER_S
    return None if secs >= max(MIN_IDLE_AFTER_S, after) else "owner_active"


_IDLE_MEASURABLE: Dict[str, Any] = {"at": 0.0, "value": None}


def idle_measurable(max_age_s: float = 300.0) -> bool:
    """Can this machine report seconds since the last input? Cached: on macOS
    the probe spawns ioreg, and the answer only changes when a session or
    display comes or goes."""
    import time as _time
    now = _time.monotonic()
    if _IDLE_MEASURABLE["value"] is None or now - _IDLE_MEASURABLE["at"] > max_age_s:
        _IDLE_MEASURABLE["value"] = human_idle_seconds() is not None
        _IDLE_MEASURABLE["at"] = now
    return bool(_IDLE_MEASURABLE["value"])


# ── heat ────────────────────────────────────────────────────────────────────
#
# The fan is how the owner finds out we exist. Where the platform reports a
# CPU temperature, back off above a threshold; where it does not, do
# nothing -- an unknown temperature is not a hot one.

DEFAULT_MAX_TEMP_C = 85.0


def cpu_temp_c() -> Optional[float]:
    """Highest current CPU package/core temperature, or None if unknowable."""
    try:
        import psutil
        temps = psutil.sensors_temperatures() or {}
    except Exception:
        return None
    best = None
    for name, entries in temps.items():
        if not any(k in name.lower() for k in ("coretemp", "k10temp", "cpu", "acpitz", "zenpower", "soc")):
            continue
        for e in entries:
            cur = getattr(e, "current", None)
            if cur is not None and (best is None or cur > best):
                best = float(cur)
    return best


def too_hot(limits: Optional[Dict[str, Any]], temp: Optional[float] = None) -> Optional[float]:
    """The temperature when it is at or over `max_temp_c` (default 85), else None."""
    t = cpu_temp_c() if temp is None else temp
    if t is None:
        return None
    cap = float((limits or {}).get("max_temp_c", DEFAULT_MAX_TEMP_C))
    return t if t >= cap else None


# ── the network the weights come over ───────────────────────────────────────
#
# Fetching a 4.7 GB model over a phone hotspot is the one thing worse than
# a flat battery. Best-effort detection of a metered connection; unknown is
# treated as unmetered, because most nodes cannot tell and the mirror is
# usually on the LAN.

_NET_CACHE: Dict[str, Any] = {"at": None, "value": None}
NET_ANSWER_TTL_S = 600          # a metered answer is kept for ten minutes: a PowerShell is not started every second (MAIN 01:22:20Z)
NET_UNMETERED_TTL_S = 60        # a no or an unknown is kept one minute at most: a change to a metered network must be seen (auditor-3 01:52:00Z)


def network_cost_type() -> Optional[str]:
    """The raw answer of Windows for this connection's cost (Unknown, Unrestricted, Fixed, Variable, or None when there is none or
    it cannot be asked). Asked in the trial's print too, so that a no can say what Windows named."""
    import platform, subprocess
    if platform.system() != "Windows":
        return None
    try:
        ps = ("[Windows.Networking.Connectivity.NetworkInformation,Windows,ContentType=WindowsRuntime]|Out-Null;"
              "$p=[Windows.Networking.Connectivity.NetworkInformation]::GetInternetConnectionProfile();"
              "if($p){$c=$p.GetConnectionCost();[string]$c.NetworkCostType}else{'none'}")
        out = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, text=True, timeout=8)
        v = out.stdout.strip()
        return v or None
    except Exception:
        return None


def metered_from_cost(cost: Optional[str]) -> Optional[bool]:
    """Fixed and Variable are metered; Unrestricted is not; Unknown, no answer and anything else are None (unknown is not metered)."""
    v = (cost or "").strip().lower()
    if v in ("fixed", "variable"):
        return True
    if v == "unrestricted":
        return False
    return None


def network_is_metered() -> Optional[bool]:
    """True/False when the platform can say; None when it cannot. The answer is kept for NET_ANSWER_TTL_S (MAIN 01:22:20Z, 4)."""
    import time as _time
    now = _time.monotonic()
    if _NET_CACHE["at"] is not None:
        ttl = NET_ANSWER_TTL_S if _NET_CACHE["value"] is True else NET_UNMETERED_TTL_S
        if now - _NET_CACHE["at"] < ttl:
            return _NET_CACHE["value"]
    value = _network_is_metered_uncached()
    _NET_CACHE.update(at=now, value=value)
    return value


def _network_is_metered_uncached() -> Optional[bool]:
    import platform, subprocess
    system = platform.system()
    try:
        if system == "Linux":
            out = subprocess.run(["nmcli", "-t", "-f", "GENERAL.METERED", "connection", "show", "--active"],
                                 capture_output=True, text=True, timeout=3)
            if out.returncode == 0 and out.stdout.strip():
                vals = [l.split(":", 1)[-1].strip().lower() for l in out.stdout.splitlines() if l.strip()]
                return any(v.startswith("yes") for v in vals)
            return None
        if system == "Windows":
            return metered_from_cost(network_cost_type())
        return None
    except Exception:
        return None


def weights_fetch_allowed(limits: Optional[Dict[str, Any]], metered: Optional[bool] = None) -> bool:
    """Do not pull gigabytes over a metered link unless the operator said so
    (`allow_metered_downloads: true`)."""
    if (limits or {}).get("allow_metered_downloads"):
        return True
    m = network_is_metered() if metered is None else metered
    return not bool(m)


def over_ram_cap(limits: Optional[Dict[str, Any]]) -> Optional[float]:
    """This process's RSS in GB when it is at or over `max_ram_gb`, else None.

    Degrading, not killing: the caller stops pulling work. A hard RLIMIT_AS
    would abort mid-chunk and lose a customer's work to enforce a ceiling
    that a pause already enforces.
    """
    if not limits:
        return None
    cap = limits.get("max_ram_gb")
    if cap is None:
        return None
    try:
        cap = float(cap)
        if cap <= 0:
            return None
        import psutil
        rss_gb = psutil.Process().memory_info().rss / 1024 ** 3
    except Exception:
        return None
    return rss_gb if rss_gb >= cap else None
