"""The start rate of the Windows worker (piece b3; auditor-3 20:24:02Z, 1): one start a minute at most, as on Linux
(serve_launch.START_MIN_INTERVAL_S, the same value). The worker asks the minute BEFORE the plan's number is taken, and treats a
start that comes too soon as a wait (its wish stays, and the start goes when the minute is over). The stamp goes with the start,
after the number is taken. The stamp is a file in the agent's state folder."""
import os
from pathlib import Path

START_MIN_INTERVAL_S = 60
LAST_START_NAME = "last-start"


class StartRate:
    def __init__(self, folder: str, interval_s: int = START_MIN_INTERVAL_S) -> None:
        self._folder = Path(folder)
        self._interval = interval_s

    def wait_left(self, now: float) -> float:
        """Seconds still to wait before a start may go (0 when it may go now)."""
        try:
            last = float((self._folder / LAST_START_NAME).read_text(encoding="ascii").strip())
        except (OSError, ValueError):
            return 0.0
        if not 0 <= now - last < self._interval:
            return 0.0
        return self._interval - (now - last)

    def stamp(self, now: float) -> None:
        self._folder.mkdir(parents=True, exist_ok=True)
        tmp = self._folder / (LAST_START_NAME + ".tmp")
        tmp.write_text(f"{int(now)}\n", encoding="ascii")
        os.replace(tmp, self._folder / LAST_START_NAME)
