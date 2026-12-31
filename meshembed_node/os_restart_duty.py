"""OS-UPDATE-RESTARTS-AGENT, the agent's minute thread (auditor-3 00:20:35Z, item 5), beside the others in run().

Every minute: the decision (os_restart.decide) with the conditions read now. The agent's own sign (its /proc/self/maps),
the launcher's libs.json and the chat's process number are read once an hour, and again right before a restart is
decided (auditor-3 00:27:16Z, item 3). The state is read once and kept in memory; memory is compared with what was last
SAVED: a changed state is saved, and a failed save goes back to the saved state, so the next minute tries again. A
restart sets the drain only after the save, and calls on_drain at once (the leave's watchdog starts with it).
The owner's own restart goes first, and a SIGTERM during our leave counts as the first signal (take_first_signal).
"""
from __future__ import annotations

import logging
import os
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, Optional

from . import os_restart as OR
from . import os_restart_caller as OC
from . import libs_stale

log = logging.getLogger(__name__)
LIBS_PATH = Path("/var/lib/meshembed-serve-launch/libs.json")
MINUTE_S = 60.0
HOUR_S = 3600.0
LEAVE_WAIT_S = 120.0
RESTART_ACTIONS = ("restart", "restart_after_wait")


def default_state_path() -> Path:
    """Computed when the thread starts, never at import (a process with no home folder must still import)."""
    return Path.home() / ".meshembed" / "os_restart.json"


_leave_lock = threading.RLock()     # RLock: a SIGTERM handler on the main thread may take it while the main thread holds it (auditor-3 00:33:37Z)
_leave = {"ours": False, "cancelled": False}


def leave_wanted() -> bool:
    with _leave_lock:
        return _leave["ours"] and not _leave["cancelled"]


def exit_code() -> int:
    """The code the process leaves with: LEAVE_CODE for our restart, 0 otherwise (and after a first signal)."""
    return OC.LEAVE_CODE if leave_wanted() else 0


def take_first_signal() -> bool:
    """A SIGTERM during our leave is the first signal: the code goes back to 0 and the drain goes on. Returns True
    when that signal was taken this way; a second signal then ends the process at once, as before."""
    with _leave_lock:
        if _leave["ours"] and not _leave["cancelled"]:
            _leave["cancelled"] = True
            return True
    return False


def _mark_leave() -> None:
    with _leave_lock:
        _leave["ours"] = True


class Duty:
    """The decision, with every input passed in. `drain` is _DRAIN; `on_drain` runs right after it is set."""

    def __init__(self, *, drain: threading.Event, quiet: Callable[[], bool], paused: Callable[[], bool],
                 systemd: Callable[[], bool], platform_ok: Callable[[], bool], read_maps: Callable[[], str],
                 read_libs: Callable[[], Optional[Dict[str, Any]]], chat_pid: Callable[[], Optional[int]],
                 on_drain: Callable[[], None] = lambda: None, state_path: Optional[Path] = None,
                 now: Callable[[], float] = time.time):
        self.drain, self.on_drain = drain, on_drain
        self.quiet, self.paused, self.systemd, self.platform_ok = quiet, paused, systemd, platform_ok
        self.read_maps, self.read_libs, self.chat_pid = read_maps, read_libs, chat_pid
        self.state_path = state_path or default_state_path()
        self.now = now
        self.state: Optional[Dict[str, Any]] = None          # read once, kept in memory
        self.saved: Optional[Dict[str, Any]] = None          # what was last saved (or read): the comparison's base
        self.look: Dict[str, Any] = {"at": None, "local_sign": False, "libs": None, "pid": None}

    def _look(self, now: float, *, force: bool = False) -> None:
        if not force and self.look["at"] is not None and 0 <= now - self.look["at"] < HOUR_S:
            return
        try:
            self.look["local_sign"] = libs_stale.stale_library_loaded(self.read_maps())
        except Exception as exc:                              # noqa: BLE001 - one word, no sign
            log.warning("os_restart_sign_unreadable %s: no sign in this look", type(exc).__name__)
            self.look["local_sign"] = False
        try:
            self.look["libs"] = self.read_libs()
        except Exception as exc:                              # noqa: BLE001
            log.warning("os_restart_libs_unreadable %s: no libs in this look", type(exc).__name__)
            self.look["libs"] = None
        try:
            self.look["pid"] = self.chat_pid()
        except Exception:                                     # noqa: BLE001
            self.look["pid"] = None
        self.look["at"] = now

    def _decide(self, now: float, quiet: bool):
        return OR.decide(
            now, local_sign=self.look["local_sign"], libs=self.look["libs"], running_pid=self.look["pid"],
            state=self.state, paused=self.paused(), systemd=self.systemd(), platform_ok=self.platform_ok(),
            quiet=quiet)

    def minute(self) -> str:
        """One decision. Returns the action (none, wait, restart, restart_after_wait)."""
        now = self.now()
        if self.state is None:
            self.state = OC.load_state(self.state_path, now)
            self.saved = dict(self.state)
        self._look(now)
        quiet = self.quiet()
        action, st, reason = self._decide(now, quiet)
        if action in RESTART_ACTIONS:
            self._look(now, force=True)                       # auditor-3 00:27:16Z item 3: the chat may be new by now
            quiet = self.quiet()
            action, st, reason = self._decide(now, quiet)
        if st != self.saved:
            if not OC.save_state(self.state_path, st):
                self.state = dict(self.saved)                 # memory back to what was saved: the next minute tries again
                log.warning("os_restart: the state is not saved, so no restart this minute")
                return "none"
            self.saved = dict(st)
        self.state = dict(st)
        if action in RESTART_ACTIONS:
            log.warning("os_restart: %s (%s); leaving after the drain with code %d", action, reason, OC.LEAVE_CODE)
            _mark_leave()
            self.drain.set()
            self.on_drain()
        return action


def start(duty: Duty) -> threading.Thread:
    """The minute thread. Ends when the drain is set (by a stop or by our restart)."""
    def loop() -> None:
        while True:
            try:
                duty.minute()
            except Exception as exc:                          # noqa: BLE001 - the thread never takes the node down
                log.warning("os_restart: look failed (%s); next minute", type(exc).__name__)
            if duty.drain.wait(MINUTE_S):
                return
    t = threading.Thread(target=loop, name="meshembed-os-restart", daemon=True)
    t.start()
    return t


def under_systemd() -> bool:
    return OC.under_systemd(os.environ)


def on_linux() -> bool:
    return sys.platform.startswith("linux")
