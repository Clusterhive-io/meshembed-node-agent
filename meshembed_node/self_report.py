"""Self-report fields for the node (C.1, auditor-3 21:12:09Z, 23:27:32Z and 00:19:56Z).

New OPTIONAL fields a node may send about itself: a claim of the node, for planning only; nothing that is a safety
check rests on them (C.2). Each field may be absent. A value counts only when the system knows it (speed above 0,
swappiness 0 to 200). One failing group never takes the others along. No serial numbers, no identifiers, no interface
addresses or names, no host names, no names of other programs (C.3).

There is one reader and it takes no parameters: the node calls read_self_report("Linux") and the tests replace the
small functions at the edge (_read, our_address_toward, _is_virtual, _speed_of, psutil.net_if_addrs). The first PR
carries the Linux swap setting, the processor flags, the C library and the link. Cards come with the second PR, with
their own readers.

The poll never waits for a read: the cache returns the last value and reads in a background thread, one read at a
time (C.1b, 23:27:32Z item 1).
"""
import os
import threading
import time
from typing import Any, Callable, Dict, List, Optional

KIT_CPU_FLAGS = ("avx2", "fma", "f16c", "bmi2")   # the flags the split kit's installer checks (mesh-di-enrol.sh:64-71)
SWAPPINESS_PATH = "/proc/sys/vm/swappiness"
CPUINFO_PATH = "/proc/cpuinfo"
DOC_ADDRESS = "192.0.2.1"          # a documentation address: the system's default-route choice when no peer is known


def _read(path: str) -> Optional[str]:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return fh.read()
    except Exception:
        return None


def swap_fields(swappiness: Optional[str]) -> Dict[str, Any]:
    """The swap SETTING only (the total is already in the memory block). 0 to 200 counts."""
    out: Dict[str, Any] = {}
    if swappiness is not None:
        try:
            v = int(swappiness.strip())
            if 0 <= v <= 200:
                out["swappiness"] = v
        except ValueError:
            pass
    return out


def cpu_fields(cpuinfo: Optional[str], glibc: Optional[str]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    if cpuinfo:
        for line in cpuinfo.splitlines():
            if line.startswith("flags"):
                have = set(line.split(":", 1)[-1].split())
                out["cpu_flags_kit"] = {f: (f in have) for f in KIT_CPU_FLAGS}
                break
    if glibc:
        out["libc_version"] = glibc.strip()
    return out


def link_fields(speed: Any, source: str) -> Dict[str, Any]:
    """Speed in Mb/s of the interface the system chose. Only a value above 0 counts (-1 and 0 mean unknown)."""
    try:
        v = int(str(speed).strip())
    except (TypeError, ValueError):
        return {}
    if v <= 0:
        return {}
    return {"link_speed_mbps": v, "link_speed_source": source}


def our_address_toward(peer: str) -> Optional[str]:
    """The local address the system would use toward `peer`. A UDP connect sends NOTHING; getsockname gives it."""
    import socket
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sk:
            sk.connect((peer, 9))
            return sk.getsockname()[0]
    except Exception:
        return None


def interface_for_address(addr: Optional[str], addrs: Dict[str, List[Any]]) -> Optional[str]:
    """The interface that owns `addr` (psutil.net_if_addrs() shape: {name: [entries with .address]}). Its name is
    used only to look up its speed; it is never reported."""
    if not addr:
        return None
    for name, entries in addrs.items():
        for e in entries:
            if getattr(e, "address", None) == addr:
                return name
    return None


def _is_virtual(iface: str) -> bool:
    """A physical NIC has a `device` link under its sysfs entry (PCI, USB, ...). Bridges, tunnels, veth and loopback
    do not: their speed is not the speed of the link, so they are absent, never reported as a number."""
    return not os.path.exists("/sys/class/net/%s/device" % iface)


def _speed_of(iface: str) -> Any:
    import psutil
    st = psutil.net_if_stats().get(iface)
    return getattr(st, "speed", None) if st is not None else None


def _glibc() -> Optional[str]:
    try:
        v = os.confstr("CS_GNU_LIBC_VERSION")
        return v.split()[-1] if v else None
    except Exception:
        return None


def _link_part(peer: Optional[str]) -> Dict[str, Any]:
    source = "peer_route" if peer else "default_route"
    addr = our_address_toward(peer or DOC_ADDRESS)
    import psutil
    iface = interface_for_address(addr, psutil.net_if_addrs())
    if iface is None or _is_virtual(iface):
        return {}
    return link_fields(_speed_of(iface), source)


def read_self_report(platform: str, peer: Optional[str] = None) -> Dict[str, Any]:
    """Linux only for now. With no peer (the node does not pass one yet), the documentation address is used and the
    link is marked default_route: nothing may be planned on that mark."""
    if platform != "Linux":
        return {}
    out: Dict[str, Any] = {}
    parts = [
        lambda: swap_fields(_read(SWAPPINESS_PATH)),
        lambda: cpu_fields(_read(CPUINFO_PATH), _glibc()),
        lambda: _link_part(peer),
    ]
    for part in parts:
        try:
            out.update(part())
        except Exception:
            pass        # a failed group is absent; the others still report (C.4)
    return out


class SelfReportCache:
    """Returns the last value at once; reads in ONE background thread, at most once per TTL (ten minutes).

    The poll never waits for a read: `get()` never calls the reader in the caller's thread. Before the first read
    completes it returns {}. While a read is still running, no second one starts. If a thread cannot be started, the
    read is given up and the next call may try again.
    """
    TTL_SECONDS = 600.0

    def __init__(self, platform: str, reader: Optional[Callable[[str], Dict[str, Any]]] = None,
                 clock: Optional[Callable[[], float]] = None):
        self._platform = platform
        self._reader = reader or (lambda p: read_self_report(p))
        self._clock = clock or time.monotonic
        self._value: Dict[str, Any] = {}
        self._at: Optional[float] = None
        self._busy = threading.Lock()
        self.reads = 0

    def _run(self) -> None:
        try:
            value = self._reader(self._platform)
        except Exception:
            value = {}
        self._value = value
        self.reads += 1
        self._busy.release()

    def get(self) -> Dict[str, Any]:
        now = self._clock()
        due = self._at is None or now - self._at >= self.TTL_SECONDS
        if due and self._busy.acquire(blocking=False):
            try:
                threading.Thread(target=self._run, daemon=True).start()
            except Exception:
                self._busy.release()          # no thread: give the lock back, so a later call can try again
                return dict(self._value)
            self._at = now
        return dict(self._value)
