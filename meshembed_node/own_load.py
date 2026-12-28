"""OWNER-MEM: our own loads are counted, so the owner's act can tell our own growth from theirs (developer, 2026-12-26;
auditor-3 18:35:58Z and 20:32:08Z).

A load of ours is a model's weights being read into this process: an embedding model (encoder.py), a batch generation model
(llm.py), and a serve plan taken but not yet answering (the duty's loading state, bound by owner_memory_duty). While one runs,
its growth is not the owner's need, so the count for the second level waits for it. The wait ends when the load ends, or after
five minutes at the most, whichever comes first.

begin() and end() nest: each begin needs one end. A load that never ends is capped by max_s, not by a forever-hold.
"""
import threading
import time
from typing import Optional

_OWN_LOAD = {"n": 0, "since": None}
_OWN_LOAD_LOCK = threading.Lock()


def begin(now: Optional[float] = None) -> None:
    with _OWN_LOAD_LOCK:
        _OWN_LOAD["n"] += 1
        if _OWN_LOAD["since"] is None:
            _OWN_LOAD["since"] = time.monotonic() if now is None else now


def end() -> None:
    with _OWN_LOAD_LOCK:
        _OWN_LOAD["n"] = max(0, _OWN_LOAD["n"] - 1)
        if _OWN_LOAD["n"] == 0:
            _OWN_LOAD["since"] = None


def pending(now: Optional[float] = None, max_s: float = 300.0) -> bool:
    """True while one of our loads runs and has run less than max_s."""
    with _OWN_LOAD_LOCK:
        if _OWN_LOAD["n"] <= 0 or _OWN_LOAD["since"] is None:
            return False
        t = time.monotonic() if now is None else now
        return (t - _OWN_LOAD["since"]) < max_s


# OWNER-MEM (auditor-3 02:07:18Z, point 1): a serve plan's hold is keyed by its plan id and has its own start (its first sight),
# so it never sets the start of the loads above. A hold counts until five minutes after its first sight, the duty releases it
# then, and a plan id is held at most once (the duty keeps the ids it has finished).
_HOLDS: dict = {}


def hold(key: str, now: float) -> None:
    """Start the hold for `key` at `now` (its first sight). A key already held keeps its start."""
    with _OWN_LOAD_LOCK:
        _HOLDS.setdefault(key, now)


def release(key: str) -> None:
    with _OWN_LOAD_LOCK:
        _HOLDS.pop(key, None)


def held_since(key: str) -> Optional[float]:
    with _OWN_LOAD_LOCK:
        return _HOLDS.get(key)


def pending_any(now: float, max_s: float = 300.0) -> bool:
    """pending(), and also: any plan hold still inside its own five minutes."""
    if pending(now, max_s):
        return True
    with _OWN_LOAD_LOCK:
        return any((now - since) < max_s for since in _HOLDS.values())
