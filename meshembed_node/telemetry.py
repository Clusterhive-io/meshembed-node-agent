"""P2 phase 2, the node side (DESIGN_P2_PHASE2_NODE_COLLECTOR_2026-11-24; operator decision (a) 10:23:53Z; auditor conditions T1-T6 and K1-K5):
the machine's own four numbers in the heartbeat, for the live view. The backend half is backend/app/node_telemetry.py (merged, W18).

THE ONE RULE: TELEMETRY CAN NEVER HARM A HEARTBEAT. block() runs inside its own try/except at the call site and ALSO catches everything
itself: a raised error, a slow read or a missing psutil omits the block and the payload is byte-identical to the one without this module.
Every read is cheap and non-blocking (psutil CPU times, memory, interface stats, a UDP connect that sends nothing): no subprocess, no shell,
no DNS lookup, no network packet of its own.

What is sent (closed, four whole numbers and the version): {"v": 1, "cpu_busy_pct": 0..100, "ram_used_mb": 0..4194304, "link_mbps": 0..400000,
"rtt_backend_ms": 0..60000}. A value the node cannot read is OMITTED (never 0, never a guess); no value at all means no block. No host name,
user name, address, interface name, process or path leaves the node: only the SPEED of the chosen interface is sent. Every number is a claim of
the machine (the backend shows it as reported and never uses it for billing, reputation, placement or routing).

Only a machine that knows it is a DESKTOP sends anything (K3): the same rule as the backend's `_corroborated_desktop` (battery report present
and "present: False", is_laptop False, no battery gate reason). A laptop, or a machine that cannot tell, sends no block. The backend's own
drop stays authoritative.

Cadence: the backend keeps one latest value per node and replaces it each beat, so a field must ride every beat once known. The link speed is
READ only every LINK_EVERY-th beat (about 60 s at the 10 s heartbeat) and the last reading is sent in between; the others are read every beat.
"""
from __future__ import annotations

import ipaddress
import logging
import os
import socket
import time
from typing import Any, Callable, Dict, Optional, Tuple
from urllib.parse import urlparse

log = logging.getLogger(__name__)

VERSION = 1
FIELDS = ("cpu_busy_pct", "ram_used_mb", "link_mbps", "rtt_backend_ms")
BOUNDS = {"cpu_busy_pct": 100, "ram_used_mb": 4194304, "link_mbps": 400000, "rtt_backend_ms": 60000}
LINK_EVERY = 6                       # the link speed is read every 6th beat (about 60 s)
DESKTOP_CACHE_S = 60.0               # the desktop decision (battery sensors, a DMI file) is re-read at most this often
RTT_ALPHA = 0.3                      # smoothing of the round trip of the heartbeat before this one
_ROUTE_PROBE = ("198.51.100.1", 9)   # TEST-NET-2: a UDP connect picks the default-route address; nothing is ever sent

# state of this process (the daemon has one heartbeat loop; a lock is not needed for a best-effort number, and every access is guarded)
_beat = 0
_cpu_prev: Optional[Tuple[float, float]] = None      # (busy, total) CPU seconds at the last beat
_rtt_ms: Optional[float] = None
_link: Optional[int] = None
_desktop: Optional[Tuple[float, bool]] = None        # (monotonic stamp, answer)


def reset() -> None:
    """Forget every reading (tests; also a clean start)."""
    global _beat, _cpu_prev, _rtt_ms, _link, _desktop
    _beat, _cpu_prev, _rtt_ms, _link, _desktop = 0, None, None, None, None


def _whole(v: Any, bound: int) -> Optional[int]:
    """A whole number inside 0..bound (clamped), or None for anything that is not a finite real number (a bool is not one)."""
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    if v != v or v in (float("inf"), float("-inf")):
        return None
    return max(0, min(bound, int(round(v))))


def is_desktop(is_laptop: Optional[bool], battery: Any, gate: Optional[str]) -> bool:
    """The backend's `_corroborated_desktop`, evaluated on the node: it must KNOW it is a desktop."""
    return (is_laptop is False and isinstance(battery, dict) and battery.get("present") is False
            and gate not in ("on_battery", "battery_low"))


def note_rtt(seconds: Any) -> None:
    """Called by the heartbeat loop with the wall time of an ANSWERED heartbeat; the value is sent with the NEXT one. Never raises."""
    global _rtt_ms
    try:
        ms = _whole(float(seconds) * 1000.0, BOUNDS["rtt_backend_ms"])
        if ms is None:
            return
        _rtt_ms = float(ms) if _rtt_ms is None else (RTT_ALPHA * ms + (1.0 - RTT_ALPHA) * _rtt_ms)
    except Exception:
        return


def _cpu_busy(psutil_mod: Any) -> Optional[int]:
    """Whole-machine busy CPU since the last beat (about 10 s: a smoothing window of its own). None on the first beat (no window yet)."""
    global _cpu_prev
    t = psutil_mod.cpu_times()
    idle = float(getattr(t, "idle", 0.0)) + float(getattr(t, "iowait", 0.0) or 0.0)
    total = 0.0
    for name in getattr(t, "_fields", ()):
        if name in ("guest", "guest_nice"):          # already counted inside user / nice on Linux
            continue
        total += float(getattr(t, name))
    busy = total - idle
    prev, _cpu_prev = _cpu_prev, (busy, total)
    if prev is None or total <= prev[1]:
        return None
    return _whole(100.0 * (busy - prev[0]) / (total - prev[1]), BOUNDS["cpu_busy_pct"])


def _ram_used_mb(psutil_mod: Any) -> Optional[int]:
    vm = psutil_mod.virtual_memory()
    return _whole((float(vm.total) - float(vm.available)) / (1024.0 * 1024.0), BOUNDS["ram_used_mb"])


def _local_address(backend_url: Optional[str]) -> Optional[str]:
    """The local address a connection to the backend leaves from, found WITHOUT a name lookup and WITHOUT sending anything: when the
    backend is an IP literal use it, otherwise use the default-route probe address (an approximation, stated: with a host name the default
    route is what carries the connection unless a VPN says otherwise)."""
    target = _ROUTE_PROBE[0]
    try:
        host = urlparse(backend_url or "").hostname
        if host:
            ipaddress.ip_address(host)               # raises for a name: no lookup is ever made
            target = host
    except Exception:
        target = _ROUTE_PROBE[0]
    fam = socket.AF_INET6 if ":" in target else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    try:
        s.settimeout(0.2)
        s.connect((target, 9))                       # UDP connect: only picks a route, no packet leaves
        return s.getsockname()[0]
    finally:
        s.close()


def _link_mbps(psutil_mod: Any, backend_url: Optional[str]) -> Optional[int]:
    """The negotiated speed (Mbit/s) of the interface that carries the backend connection. The interface NAME never leaves this function.
    psutil reports 0 where the OS cannot tell (macOS, many virtual NICs): that is 'not measured' (None), never 0."""
    addr = _local_address(backend_url)
    if not addr:
        return None
    stats = psutil_mod.net_if_stats()
    for ifname, addrs in psutil_mod.net_if_addrs().items():
        if any(getattr(a, "address", None) == addr for a in addrs):
            st = stats.get(ifname)
            speed = getattr(st, "speed", 0) if st is not None else 0
            if isinstance(speed, bool) or not isinstance(speed, (int, float)) or speed <= 0:
                return None
            return _whole(speed, BOUNDS["link_mbps"])
    return None


def _try(fn: Callable[[], Optional[int]]) -> Optional[int]:
    try:
        return fn()
    except Exception as exc:                          # a read that fails is a field that is missing, nothing more
        log.debug("telemetry read failed: %s", type(exc).__name__)
        return None


def block(is_laptop_fn: Callable[[], Optional[bool]], battery_fn: Callable[[], Any], gate: Optional[str], backend_url: Optional[str],
          psutil_mod: Any = None, now: Optional[float] = None) -> Optional[Dict[str, int]]:
    """The block for THIS beat, or None (omit it). Never raises. The three callables are the worker's own laptop and battery reads, so the
    desktop decision is the one the backend corroborates."""
    global _beat, _link, _desktop
    try:
        if os.environ.get("MESHEMBED_NODE_TELEMETRY", "1") == "0":     # the owner's switch: off means no block at all
            return None
        mono = time.monotonic() if now is None else now
        if _desktop is None or mono - _desktop[0] >= DESKTOP_CACHE_S or mono < _desktop[0]:
            _desktop = (mono, is_desktop(is_laptop_fn(), battery_fn(), gate))
        # a gate reason that says "on battery" turns a cached desktop answer off at once (cheap string test, every beat)
        if not _desktop[1] or gate in ("on_battery", "battery_low"):
            return None
        if psutil_mod is None:
            import psutil as psutil_mod               # type: ignore[no-redef]
        _beat += 1
        out: Dict[str, int] = {}
        cpu = _try(lambda: _cpu_busy(psutil_mod))
        if cpu is not None:
            out["cpu_busy_pct"] = cpu
        ram = _try(lambda: _ram_used_mb(psutil_mod))
        if ram is not None:
            out["ram_used_mb"] = ram
        if _link is None or (_beat - 1) % LINK_EVERY == 0:
            got = _try(lambda: _link_mbps(psutil_mod, backend_url))
            if got is not None:
                _link = got
        if _link is not None:
            out["link_mbps"] = _link
        if _rtt_ms is not None:
            rtt = _whole(_rtt_ms, BOUNDS["rtt_backend_ms"])
            if rtt is not None:
                out["rtt_backend_ms"] = rtt
        if not out:
            return None
        return {"v": VERSION, **out}
    except Exception as exc:
        log.debug("telemetry block omitted: %s", type(exc).__name__)
        return None
