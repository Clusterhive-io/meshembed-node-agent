"""OS-UPDATE-RESTARTS-AGENT, the agent's decision (auditor-3 22:59:38Z; design Rev 1-4). Pure: the caller reads the sign and
the clock, and acts on the answer. Actions: "none", "wait" (a sign, not yet quiet), "restart" (a quiet moment), and
"restart_after_wait" (24 h since the first sign: restart after the 120 s wait even if not quiet).

Rules: a sign is the agent's own list, or the chat server's libs.json when `stale`, `at` is younger than two hours and the
pid is the one running now. The first sign and the last restart of this kind are remembered on disk (the state dict).
Times that are unreadable or in the future count as just made: never a restart at once. One restart of this kind per 24 h,
so a sign that stays after the restart does not restart for ever. Never while paused, without systemd above (no
INVOCATION_ID: nobody would start it again), or on another platform."""
from __future__ import annotations

import math
from typing import Any, Dict, Optional, Tuple

DAY_S = 86400.0
LIBS_MAX_AGE_S = 7200.0
SIGN_STAND_S = 1800.0          # a sign must have stood 30 min before any restart (the system's update may still run)


def _valid_time(v: Any, now: float) -> Optional[float]:
    """Only a finite time above zero, not later than now, is a time; anything else is None (unreadable)."""
    if isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) and 0 < v <= now:
        return float(v)
    return None


def _sign(local_sign: bool, libs: Optional[Dict[str, Any]], running_pid: Optional[int], now: float) -> bool:
    if local_sign:
        return True
    if not libs or not running_pid:
        return False
    at = _valid_time(libs.get("at"), now)
    return bool(libs.get("stale")) and at is not None and now - at < LIBS_MAX_AGE_S and libs.get("pid") == running_pid


def decide(now: float, *, local_sign: bool, libs: Optional[Dict[str, Any]], running_pid: Optional[int],
           state: Dict[str, Any], paused: bool, systemd: bool, platform_ok: bool,
           quiet: bool) -> Tuple[str, Dict[str, Any], str]:
    st = dict(state)
    if paused:
        return "none", st, "paused"
    if not systemd:
        return "none", st, "no_systemd"
    if not platform_ok:
        return "none", st, "platform"
    if not _sign(local_sign, libs, running_pid, now):
        st["first_sign"] = None
        return "none", st, "no sign"
    first = _valid_time(st.get("first_sign"), now)
    if first is None:
        first = now                                             # unreadable or future: the count starts now
    st["first_sign"] = first
    if st.get("last_restart") is not None:
        last = _valid_time(st.get("last_restart"), now)
        if last is None:
            last = now                                          # unreadable or future: mended to now, so the 24 h run
            st["last_restart"] = now
        if now - last < DAY_S:
            st["first_sign"] = None                             # the sign counts anew when the 24 h are over
            return "none", st, "a restart of this kind was less than 24 h ago"
    if now - first < SIGN_STAND_S:
        return "wait", st, "sign seen, has not yet stood 30 minutes"
    if quiet:
        st["last_restart"] = now
        st["first_sign"] = None                                 # after a restart the first sign counts anew
        return "restart", st, "quiet moment (no held work, no split share, no update of ours pending, between questions)"
    if now - first >= DAY_S:
        st["last_restart"] = now
        st["first_sign"] = None
        return "restart_after_wait", st, "24 h since the first sign: restart after the 120 s wait"
    return "wait", st, "sign seen, not yet a quiet moment"
