"""The Windows launcher, fifth piece (developer2, 2026-12-27, rev 2 with auditor-3 20:42:13Z/20:42:32Z and auditor MAIN 20:41:41Z).

The watch of one started server, pure parts:
- the expiry: a whole number of seconds, finite, later than now, and not further away than serve_plan.MAX_LIFETIME_S (the
  server's own figure); refused at the start, and at a renewal the answer is False;
- due: on the WALL clock and on the MONOTONIC clock, whichever is due first (a clock set back cannot extend a plan); once due,
  always due (a renewal after the expiry is refused);
- renewal in place: only the timer moves, and only when the caller has verified the plan (the duty's own checks: signature,
  nonce, fields, MIN_REMAINING_S: the same functions as on Linux); an equal expiry is True and nothing moves;
- health: a missed answer is NOT an end; it is reported as unit_not_answering, as on Linux (the duty asks again);
- the stop reasons, in a fixed order: plan_revoked, server_ended, plan_expired. launcher_stopped is set by the launcher when the
  duty asks it to stop (nothing else sets it); server_ended and launcher_stopped are NEW for the backend too: what serve_warmset
  does with them is to be written before they go anywhere.
- the output: kept only while the model loads, bounded, under a lock; stop_keeping discards at once; a question may be handed
  to the server only when nothing is kept any more (may_send_question). No file is written; nothing kept is ever in a message.
"""
from __future__ import annotations

import math
import threading
from typing import Optional

from meshembed_node.serve_plan import MAX_LIFETIME_S

STOP_REASONS = ("plan_expired", "plan_revoked", "server_ended", "launcher_stopped")
UNIT_NOT_ANSWERING = "unit_not_answering"


def _whole_seconds(value) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    if isinstance(value, float) and not math.isfinite(value):
        return False
    return float(value) == int(value)


class Watch:
    def __init__(self, expires_at, now: float, mono: float) -> None:
        """expires_at: the plan's expiry on the wall clock (whole seconds). now, mono: the wall and monotonic clocks now.
        Refused (ValueError) when the expiry is not a whole finite number of seconds, not later than now, or further away than
        the longest plan the server gives out."""
        if not _whole_seconds(expires_at) or int(expires_at) <= now or int(expires_at) - now > MAX_LIFETIME_S:
            raise ValueError("the plan's expiry is not a whole number of seconds within the longest plan")
        self.expires_at = int(expires_at)
        self._mono_deadline = mono + (self.expires_at - now)
        self._sticky_due = False
        self.renewed = 0

    def due(self, now: float, mono: float) -> bool:
        if self._sticky_due or now >= self.expires_at or mono >= self._mono_deadline:
            self._sticky_due = True
        return self._sticky_due

    def seconds_left(self, now: float, mono: float) -> int:
        """The smaller of the wall-clock and the monotonic count: a clock set back never says more time than the plan has."""
        wall = self.expires_at - now
        mon = self._mono_deadline - mono
        return max(0, int(min(wall, mon)))

    def can_renew(self, new_expires_at, now: float, mono: float, verified: bool) -> bool:
        """Whether renew would say yes, WITHOUT moving anything (auditor MAIN 16:25:58Z, 3): asked before the number is written."""
        if not verified or self._sticky_due or self.due(now, mono):
            return False
        if not _whole_seconds(new_expires_at):
            return False
        new = int(new_expires_at)
        if new == self.expires_at:
            return True
        return not (new <= self.expires_at or new <= now or new - now > MAX_LIFETIME_S)

    def renew(self, new_expires_at, now: float, mono: float, verified: bool) -> bool:
        """True: renewed in place (only the timer moved), or an equal expiry (nothing moved). False: refused; the duty then starts
        the plan anew. Refused when the caller has not verified the plan, the expiry is not whole, not later, past the longest
        plan, or the watch is already due."""
        if not self.can_renew(new_expires_at, now, mono, verified):      # the same five conditions, once (auditor-3 19:33:21Z, 2)
            return False
        new = int(new_expires_at)
        if new == self.expires_at:
            return True
        self._mono_deadline = mono + (new - now)
        self.expires_at = new
        self.renewed += 1
        return True


def health_report(answered_after_load: Optional[bool]) -> Optional[str]:
    """A missed health answer is reported, never an end (the duty asks again, as on Linux). None while the model still loads."""
    if answered_after_load is False:
        return UNIT_NOT_ANSWERING
    return None


def exit_family(code: Optional[int]) -> str:
    if code is None:
        return "unknown"
    return "clean" if code == 0 else "other"


def stop_reason(now: float, mono: float, watch: Watch, child_alive: bool, revoked: bool = False) -> Optional[str]:
    """The reason to stop now, or None. Fixed order: a revoked plan, then the server gone, then the expiry (wall or monotonic)."""
    if revoked:
        return "plan_revoked"
    if not child_alive:
        return "server_ended"
    if watch.due(now, mono):
        return "plan_expired"
    return None


class OutputKeeper:
    """Keeps the last few bytes of the server's output while the model loads, and only then; under a lock; no file, no text out."""

    def __init__(self, keep_bytes: int = 4096) -> None:
        self.keep_bytes = keep_bytes
        self.total = 0
        self._buf = bytearray()
        self._keeping = True
        self._lock = threading.Lock()

    def feed(self, data: bytes) -> None:
        with self._lock:
            self.total += len(data)
            if self._keeping:
                self._buf += data
                if len(self._buf) > self.keep_bytes:
                    del self._buf[: len(self._buf) - self.keep_bytes]

    def saw(self, needle: bytes) -> bool:
        with self._lock:
            return self._keeping and needle in self._buf

    def stop_keeping(self) -> None:
        with self._lock:
            self._keeping = False
            self._buf = bytearray()

    @property
    def keeping(self) -> bool:
        with self._lock:
            return self._keeping

    @property
    def kept(self) -> int:
        with self._lock:
            return len(self._buf)

    def __repr__(self) -> str:                  # nothing kept ever appears in a message
        return f"OutputKeeper(total={self.total}, keeping={self.keeping})"


def may_send_question(keeper: OutputKeeper) -> bool:
    """A question may go to the server only once nothing is kept: the stop comes before the first question, by order, not by time."""
    return not keeper.keeping
