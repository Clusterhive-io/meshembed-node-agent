"""The wiring of the Windows launcher, in one place (auditor-3 01:40:50Z, 01:42:16Z): one function builds the fourteen steps of
start_server from the handed-in Windows pieces; one builds the Launcher with EVERY argument set (a forgotten optional argument
would leave the worker silent). Each step is one to three lines; the rules are in the functions they call. The gate stays shut:
why_off keeps saying serve_launcher_not_built on Windows until the trial by hand has both auditors' word."""

from dataclasses import dataclass, field
import logging
import os
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from meshembed_node import win_launch_plan as P
from meshembed_node import win_launch_worker as W
from meshembed_node import win_launch_pieces as PC
from meshembed_node import win_launch_watch as WT
from meshembed_node.win_serve_platform import renew_same   # the five plan fields, as Linux compares them (auditor-3 02:06:22Z, 7)
from meshembed_node import win_pipe_reader as R
from meshembed_node import win_start_server as S

_log = logging.getLogger("meshembed.win_launcher")



@dataclass
class StartHandle:
    """What start_server gives back (auditor-3 01:46:00Z, 3): the job, the process, all files, the pipe's end and its reader.
    end_server, server_gone and release work on just this. The reader is a thread, never closed; the pipe's end is closed only
    after the reader has ended (or, if it does not end in 2 s, left open with one log line). Every close is attempted; the first
    error is raised at the end (auditor-3 01:47:10Z, 2 and 3). ending: once the end is asked, the process alone answers."""
    job: Any = None
    process: Any = None
    files: List[Any] = field(default_factory=list)
    pipe_end: Any = None
    reader: Any = None
    released: bool = False
    ending: bool = False
    keeper: Any = None                  # this start's own output keeper (auditor-3 02:02:45Z, 2): made new at each start
    entry: Any = None                   # this start's model entry (piece b2): dropped when the server is gone

    def mark_ending(self) -> None:
        self.ending = True

    def release_once(self, close: Callable[[Any], None], reader_wait_s: float = 2.0) -> None:
        if self.released:
            return
        self.released = True
        first: Optional[BaseException] = None

        def attempt(run: Callable[[], None]) -> None:
            nonlocal first
            try:
                run()
            except BaseException as ex:          # noqa: BLE001 -- every close is attempted; the first error is raised at the end
                if first is None:
                    first = ex
        for f in self.files:                     # files are file objects: closed by their own close (auditor-3 02:02:45Z, 1)
            attempt(f.close)
        if self.pipe_end is not None:
            if self.reader is None or self.reader.ended(reader_wait_s):
                attempt(lambda: close(self.pipe_end))
            else:
                _log.warning("the output pipe's reader did not end; its end is left open")
        proc_handle = getattr(self.process, "process_handle", None)
        if proc_handle is not None:
            attempt(lambda: close(proc_handle))
        if self.job is not None:
            attempt(lambda: close(self.job))
        if first is not None:
            raise first


def server_gone_or_dead_reader(gone_by_process: Callable[[Any], bool], handle: StartHandle) -> bool:
    """server_gone: until the end is asked, a dead reader with a living process counts as gone (server_ended), so the worker ends
    it the ordinary way. Once the end is asked (handle.ending), the process alone answers (auditor-3 01:47:10Z, 1)."""
    if handle.reader is not None and not handle.ending:
        if R.must_end_server(handle.reader, process_alive=not gone_by_process(handle)):
            return True
    return gone_by_process(handle)


ARGS_REQUIRED = ("cpu_flags", "check_socket_length", "check_links", "make_socket_folder", "check_model", "open_files",
                 "make_container", "make_temp_env", "set_rights", "check_limits", "make_command_line", "make_pipe",
                 "start_in_job", "undo_pipe", "undo_files")
# auditor-3 01:51:09Z: the container profile stays until the uninstall, the rights stand, the socket folder is emptied by the
# clearing after every end; so those three steps have no undo and are not in ARGS_REQUIRED.


def build_steps(pieces: Dict[str, Callable[..., Any]]) -> Dict[str, S.Step]:
    """The fourteen steps of the page, in STEP_ORDER's names. A missing piece is a TypeError here, not a silent step."""
    p = pieces
    missing = [n for n in ARGS_REQUIRED if n not in p]
    if missing:
        raise TypeError("the launcher needs these pieces: " + ", ".join(missing))
    return {
        "processor": (lambda st: P.processor_refusal(p["cpu_flags"]()), None),
        "stop_and_time": (lambda st: None, None),          # the frame asks "still wanted" and the time before every step
        "socket_length": (lambda st: p["check_socket_length"](), None),
        "links": (lambda st: p["check_links"](), None),
        "socket_folder": (lambda st: p["make_socket_folder"](), None),
        "model": (lambda st: p["check_model"](), None),
        "files": (lambda st: p["open_files"](st), p["undo_files"]),
        "container": (lambda st: p["make_container"](), None),
        "temp_env": (lambda st: p["make_temp_env"](st), None),
        "rights": (lambda st: p["set_rights"](st), None),
        "limits": (lambda st: p["check_limits"](st), None),
        "command_line": (lambda st: p["make_command_line"](st), None),
        "pipe": (lambda st: p["make_pipe"](), p["undo_pipe"]),
        "start": (lambda st: p["start_in_job"](st), None),  # start_in_job has its own undo: the server ended, its handles closed
    }


def build_launcher(start_server, end_server, server_gone, clear, verify, look, release, take_number,
                   health, stop_keeping, clock, mono, start_rate=None) -> W.Launcher:
    """The Launcher with every argument set (none defaulted to None): the worker is loud when one is missing."""
    for name, value in (("start_server", start_server), ("end_server", end_server), ("server_gone", server_gone),
                        ("clear", clear), ("verify", verify), ("look", look),
                        ("release", release), ("take_number", take_number), ("health", health),
                        ("stop_keeping", stop_keeping), ("clock", clock), ("mono", mono), ("start_rate", start_rate)):
        if value is None:
            raise TypeError(f"the launcher needs {name}")
    return W.Launcher(start_server, end_server, server_gone, lambda budget: clear(budget, clock, mono), clock, mono,
                      verify, look, release=release, take_number=take_number, health=health, stop_keeping=stop_keeping,
                      start_rate=start_rate)


def make_start_server(*, api0, api_for, read_figures, paths, local_dir, files_for, keeper_factory, clock, open_one, state_folder,
                      entry=None, forget_cache=None):
    """start_server(plan, still_wanted) for the worker (auditor-3 01:57:25Z, 7): the REAL pieces and the REAL frame, once per
    start, from the plan. Returns the StartHandle that end_server, server_gone and release work on. files_for(plan) is the
    compared list of (path, sha, word, missing word): the set's MANIFEST is read by the caller, not here. keeper_factory()
    makes a new output keeper for each start (auditor-3 02:02:45Z, 2). entry: the agent's ModelEntry (made once at the build);
    each start takes its own hold (entry.hold), so the entry of one start is never dropped by another start's release
    (auditor MAIN 20:03:58Z, 1)."""
    def start_server(plan, still_wanted):
        if plan.get("draft_sha") is not None:                 # a draft model is not for this launcher: before anything is made
            raise P.LaunchRefused("plan_refused", "a plan with a draft model is not for this launcher")

        def seconds_left():
            return plan["expires_at"] - clock()
        keeper = keeper_factory()
        hold = entry.hold(plan.get("model_sha")) if entry is not None else None     # this start's own hold
        pieces = PC.windows_pieces(paths, read_figures, ctx=plan["ctx"], slots=plan["slots"], model_sha=plan["model_sha"],
                                   files=files_for(plan), local_dir=local_dir, api0=api0, api_for=api_for,
                                   open_one=open_one, still_wanted=still_wanted, seconds_left=seconds_left,
                                   not_wanted_exc=W.NotWanted, output_keeper=keeper, entry=hold, forget_cache=forget_cache)
        try:
            state = S.run(build_steps(pieces), {}, still_wanted, seconds_left, W.NotWanted)
        except BaseException:                               # a start that fails after the grant takes its entry off (MAIN 18:37:12Z)
            if hold is not None:
                hold.drop()
            raise
        return StartHandle(job=state["start"]["job"], process=state["start"]["process"], files=state["handles"],
                           pipe_end=state["pipe"]["read"], reader=state["pipe"]["reader"], keeper=keeper, entry=hold)
    return start_server


def end_server_by(api0):
    """Asks the end: the mark first (the process alone answers after it), then the process is ended."""
    def end_server(handle):
        handle.mark_ending()
        return api0.end_process(handle.process)
    return end_server


def server_gone_by(api0):
    """The process has ended (its exit code is there); a dead reader counts only until the end is asked."""
    def server_gone(handle):
        return server_gone_or_dead_reader(lambda h: api0.exit_code(h.process) is not None, handle)
    return server_gone


def release_by(api0):
    """Releases the handle once: each thing closed once, every close tried (StartHandle.release_once). Then the start's model
    entry is taken off (the server is gone; piece b2)."""
    def release(handle):
        try:
            return handle.release_once(api0.close)
        finally:
            if handle.entry is not None:
                handle.entry.drop()
    return release


def stop_keeping_of(handle) -> None:
    """The worker's stop_keeping(handle): the handle's own keeper lets the output go (auditor-3 02:06:22Z, 5)."""
    handle.keeper.stop_keeping()


def question_of(handle) -> bool:
    """may_send_question for the running server: looks at the handle's own keeper, not at another start's."""
    return WT.may_send_question(handle.keeper)



NONCE_STORE_NAME = "serve-plan-nonces.json"


def nonce_store_for(state_folder: str):
    """THE one number store of the agent (b3): the same file for the pre-check (read only) and the take (the write). The file is
    serve-plan-nonces.json in the agent's own state folder, which the container has no rights on (auditor-3 02:10:08Z)."""
    from meshembed_node.split_plan_verify import NonceStore
    return NonceStore(Path(state_folder) / NONCE_STORE_NAME)


def take_number_for(state_folder: str):
    """take_number for the worker: number_writer does the one write on the store of nonce_store_for; a write that fails raises, so
    the plan is not taken (no start on it)."""
    from meshembed_node.win_serve_platform import number_writer
    return number_writer(nonce_store_for(state_folder))
