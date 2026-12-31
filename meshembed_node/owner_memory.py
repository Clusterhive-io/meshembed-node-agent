"""OWNER-MEM, the node's rule (developer, 2026-12-26; auditor-3 20:21:06Z, points 2, 4 and 5; design DESIGN_OWNER_MEM_G-S8_2026-12-25.md).

Pure: no I/O, no thread, no clock of its own. The caller reads the memory and passes it in with the time. Nothing here
starts or stops anything; the loop that reads and acts is a separate change (after N-C57, the order is the orchestrator's).

The line: the reserve the planner already uses, the larger of 1 GiB and the owner's reserve (no new setting).
The act: three reads running under THREE QUARTERS of the reserve, or one read under HALF of it. On Linux, where
/proc/pressure is read, also: three reads running with pressure at least 10 % and swap going out.
The return: the full reserve plus the model's need, held continuously for the wait. The wait is 10 minutes after the first
end in a day, then 20, 40 and 60 minutes after each further end in the same 24 hours (60 at most).
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Deque, Optional

GIB_MB = 1024
DEFAULT_MIN_RESERVE_MB = 1024
THREE_QUARTERS = 0.75
HALF = 0.5
TWICE = 2.0                             # auditor-3 (12-30 14:17:12Z): pressure counts only with free memory under TWICE the reserve
PRESSURE_MIN = 10.0                     # percent
RUN = 3                                 # reads running
GAP_S = 30.0                            # auditor-3 (12-26 13:47:40Z): a gap of more than this between two reads empties the row
DAY_S = 24 * 3600
WAITS_S = (10 * 60, 20 * 60, 40 * 60, 60 * 60)   # the first end, the second, the third, every one after


def reserve_mb(owner_reserve_gb: Optional[float]) -> float:
    """The line: the larger of 1 GiB and the owner's reserve_ram_gb (no new setting)."""
    owner = float(owner_reserve_gb or 0) * GIB_MB
    return max(float(DEFAULT_MIN_RESERVE_MB), owner)


def pressure_counts(available_mb: float, reserve_mb: float, pressure: Optional[float], swap_out: bool) -> bool:
    """THE pressure that counts (auditor-3 14:23:15Z): pressure at least PRESSURE_MIN, pages going out, and the free
    memory under TWICE the reserve. The act, the return and level 2 all ask this one function, so no place can forget
    the free-memory guard. Pressure from other programs on a machine with plenty free never sends a model away."""
    return (pressure is not None and pressure >= PRESSURE_MIN and bool(swap_out)
            and float(available_mb) < TWICE * float(reserve_mb))


def wait_after(ends_in_day: int) -> float:
    """The return wait after the given number of ends in the last 24 hours (1 = this is the first)."""
    i = min(max(ends_in_day, 1), len(WAITS_S)) - 1
    return float(WAITS_S[i])


@dataclass
class OwnerMemoryRule:
    reserve_mb: float
    pressure_line: bool = False          # True only where /proc/pressure is read (Linux)
    _reads: Deque[tuple] = field(default_factory=lambda: deque(maxlen=RUN))
    acting: bool = False
    _ends: list = field(default_factory=list)      # times (s) of the acts that ended
    _room_since: Optional[float] = None
    _last_t: Optional[float] = None

    def _crossed(self) -> bool:
        if len(self._reads) == RUN and all(r[1] < THREE_QUARTERS * self.reserve_mb for r in self._reads):
            return True
        if self._reads and self._reads[-1][1] < HALF * self.reserve_mb:
            return True
        return False

    def pressure_now(self, available_mb: float, pressure: Optional[float], swap_out: bool) -> bool:
        """The pressure condition of one read, the one that counts (pressure_counts). A Mac or a Windows machine with
        no figure is never in it."""
        return pressure_counts(available_mb, self.reserve_mb, pressure, swap_out)

    def _pressure_crossed(self) -> bool:
        # the pressure way counts only when the free memory is also under TWICE the reserve (auditor-3 14:17:12Z):
        # pressure from other programs on a host with plenty free never sends a model away
        if not self.pressure_line or len(self._reads) < RUN:
            return False
        last = list(self._reads)[-RUN:]
        return all(self.pressure_now(r[1], r[2], r[3]) for r in last)

    def observe(self, now: float, available_mb: float, need_mb: float = 0.0,
                pressure: Optional[float] = None, swap_out: bool = False) -> Optional[str]:
        """One read. Returns 'act' when the owner's memory is needed now, 'return' when the model may come back,
        None otherwise. The act is written once: a further read while acting returns None."""
        if self._last_t is not None and now - self._last_t > GAP_S:
            # a sleep, or a loop that hung: the reads do not follow each other, so the row and the room start anew
            self._reads.clear()
            self._room_since = None
        self._last_t = now
        self._reads.append((now, float(available_mb), pressure, bool(swap_out)))
        self._ends = [t for t in self._ends if now - t < DAY_S]
        if not self.acting:
            if self._crossed() or self._pressure_crossed():
                self.acting = True
                self._room_since = None
                return "act"
            return None
        # acting: the model comes back only after the full reserve plus its need, held for the wait
        # the return asks the pressure too (auditor-3 18:32:04Z): with pressure and swapping still going, the model waits
        # the same guard as the act: pressure keeps the model away only while the free memory is under TWICE the reserve
        pressure_holds = self.pressure_now(float(available_mb), pressure, swap_out)
        room = float(available_mb) >= self.reserve_mb + float(need_mb) and not pressure_holds
        if not room:
            self._room_since = None
            return None
        if self._room_since is None:
            self._room_since = now
        wait = wait_after(len(self._ends) + 1)
        if now - self._room_since >= wait:
            self.acting = False
            self._ends.append(now)
            self._room_since = None
            return "return"
        return None
