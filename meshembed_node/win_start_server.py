"""start_server, whole, in the order of the half page rev 2 (0222e2b4cac9), auditor-3's list (23:03:44Z) and its frame
points (00:14:55Z). Each step is an action (state -> value) with an undo (state -> None), handed in: the Windows calls are behind them.

Rules of the frame:
- Before the first step, the list is checked: every name present, nothing unknown (a fault of ours: server_not_started).
- Before EVERY step: still wanted (else not_wanted_exc, no refusal); before "process": at least 60 s of the plan left.
- A step that fails part-way gives back what it made so far: it registers each made thing in state["_partial"] as it makes it;
  the frame undoes those (reverse, once each) before it undoes the completed steps.
- Undo order: the completed steps in reverse (process ended first, then job, pipe, rights, files last). Nobody tidies it.
- An undo that fails: one log line with the step's name and the error's name only. An undo that reports the process was not
  seen gone (returns False) leaves maybe_running = True on the error that leaves the frame; the worker then runs its first
  breath before any start.
- The fit of the model against the limit is checked by the limits step itself, against what is free then (not here).
"""
import logging
from typing import Any, Callable, Dict, List, Optional, Tuple

from meshembed_node.win_launch_plan import LaunchRefused

_log = logging.getLogger("meshembed.win_start_server")

# 0 processor; 1 stop and time (before every step, the frame asks); 2 socket length; 3 links; 4 socket folder; 5 model present;
# 6 files opened and summed; 7 container; 8 Temp and environment; 9 rights; 10 limits (the figures, and the fit a second time);
# 11 command line; 12 pipe; 13 start = win_launch_job.start_in_job (suspended, container, job, resumed; its undo ends the server)
# (auditor-3 00:45:50Z: start_in_job stays whole, one step)
STEP_ORDER = ("processor", "stop_and_time", "socket_length", "links", "socket_folder", "model", "files", "container",
              "temp_env", "rights", "limits", "command_line", "pipe", "start")

Step = Tuple[Callable[[Dict[str, Any]], Any], Optional[Callable[[Dict[str, Any]], Any]]]


def _check_list(steps: Dict[str, Step]) -> None:
    missing = [n for n in STEP_ORDER if n not in steps]
    unknown = [n for n in steps if n not in STEP_ORDER]
    if missing or unknown:
        raise LaunchRefused("server_not_started", "the list of steps is not the one of the page (a fault of ours)")


def _undo(name: str, undo: Callable, state: Dict[str, Any]) -> bool:
    """Runs one undo once. Returns False when the undo reports the thing was not seen gone. A failure is logged by name only."""
    try:
        result = undo(state)
        return result is not False
    except Exception as ex:                                   # noqa: BLE001 -- the step's name and the error's name only
        _log.warning("undo of step %s failed: %s", name, type(ex).__name__)
        return False


def run(steps: Dict[str, Step], state: Dict[str, Any], still_wanted: Callable[[], bool],
        seconds_left: Callable[[], float], not_wanted_exc: type) -> Dict[str, Any]:
    _check_list(steps)
    done: List[Tuple[str, Callable]] = []
    maybe_running = False
    state.setdefault("_partial", [])
    try:
        for name in STEP_ORDER:
            if not still_wanted():
                raise not_wanted_exc()
            if name == "start" and seconds_left() < 60:
                raise LaunchRefused("plan_expires_too_soon", "less than a minute of the plan is left before the process is made")
            action, undo = steps[name]
            state[name] = action(state)
            parts = list(state.get("_partial") or [])
            if parts and undo is None:
                raise LaunchRefused("server_not_started", f"step {name} made parts and has no undo (a fault of ours)")
            state["_partial"] = []                     # from here on the step's own undo is responsible for its parts (auditor-3 00:17:52Z, 1)
            if undo is not None:
                done.append((name, undo))
        return state
    except BaseException as ex:
        # what a failing step made so far (registered as it was made), then the completed steps, in reverse
        for thing in reversed(list(state.get("_partial", []))):
            if not _undo("partial", thing, state):
                maybe_running = True
        state["_partial"] = []
        for name, undo in reversed(done):
            if not _undo(name, undo, state):
                maybe_running = True
        ex.maybe_running = maybe_running or bool(getattr(ex, "maybe_running", False))   # "or": a True from inside is kept (auditor-3 00:45:50Z, 3)
        raise
