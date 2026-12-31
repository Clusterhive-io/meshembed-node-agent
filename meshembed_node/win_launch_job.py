"""The Windows launcher, second piece (developer2, 2026-12-27, rev 3 + auditor-3 17:49:31Z): the job and the start, pure.

The start, in this order: validate the asked figures; create the job; set its memory limit, one-process limit, processor
share and kill-on-close, and READ THEM BACK (each with its flags, a rate alone proves nothing) before anything exists;
create the process SUSPENDED in the server's container, with the environment block, below-normal priority, no window and
no inherited handles; read back from the process that it runs in the container; assign to the job; read back that it is in
the job; resume and answer yes or no; close the thread handle. Any failure ends the process if it exists and closes every
handle, each clearing step on its own, and keeps the FIRST reason.

The Windows calls are behind Api: the launcher passes the real ones; the tests pass a fake. Refusal words (rev 3 section 2,
one new): container_not_set, job_limit_not_set, process_limit_not_set, cpu_limit_not_set, assign_failed, and server_not_started
(new: creation or resume; the console's sentence "The chat server could not be started on this computer.").
"""
from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional, Protocol, TypeVar

T = TypeVar("T")
MAX_CPU_RATE = 10000


class JobRefused(Exception):
    """One of the words above: the start does not happen; the clearing has been done, the first reason kept."""

    def __init__(self, word: str, detail: str = "") -> None:
        super().__init__(word + (f": {detail}" if detail else ""))
        self.word = word


class Proc(Protocol):
    process_handle: Any
    thread_handle: Any


class Api(Protocol):
    def create_job(self) -> Any: ...                                   # None = not made
    def set_basic_limits(self, job: Any, memory_mb: int) -> None: ...          # the process memory limit (committed, per process),
                                                                               # one-process, kill-on-close, no breakaway
    def set_cpu_limit(self, job: Any, cpu_rate: int) -> None: ...             # the processor share, hard cap
    def read_limits(self, job: Any) -> Dict[str, Any]: ...             # memory_mb, one_process, kill_on_close, breakaway,
                                                                        # cpu_enabled, cpu_hard, cpu_rate
    def create_suspended(self, cmd: List[str], env_block: str, container_sid: str) -> Optional[Proc]: ...
        # cmd[0] is the program's FULL path; the start folder is its own folder; below-normal priority; no window;
        # only the handles it is given inherited; both handles returned
    def container_of(self, proc: Proc) -> Optional[str]: ...           # the container's SID the process runs in, read from it
    def assign(self, job: Any, proc: Proc) -> bool: ...
    def in_job(self, job: Any, proc: Proc) -> bool: ...
    def resume(self, proc: Proc) -> bool: ...                          # True = resumed
    def end_process(self, proc: Proc) -> bool: ...                     # True = seen to have ended
    def close(self, handle: Any) -> None: ...                                  # raises when Windows refuses the close
    def release_output(self) -> None: ...                                      # closes the output's write end if it was never used


def _whole(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _step(word: str, what: str, fn: Callable[[], T]) -> T:
    """A Windows call that raises becomes that step's word, with the step's name; never a bare error."""
    try:
        return fn()
    except Exception as ex:                      # noqa: BLE001 -- every Windows error is a refusal of this start
        raise JobRefused(word, f"{what} raised {type(ex).__name__}") from ex


def check_asked(memory_mb: Any, cpu_rate: Any, container_sid: Any) -> None:
    if not _whole(memory_mb) or memory_mb <= 0:
        raise JobRefused("job_limit_not_set", "the memory figure is not a whole number above 0")
    if not _whole(cpu_rate) or not (1 <= cpu_rate <= MAX_CPU_RATE):
        raise JobRefused("cpu_limit_not_set", f"the processor rate is not a whole number from 1 to {MAX_CPU_RATE}")
    if not isinstance(container_sid, str) or not container_sid.startswith("S-1-"):
        raise JobRefused("container_not_set", "the container's SID is missing")


def check_limits(back: Dict[str, Any], memory_mb: int, cpu_rate: int) -> None:  # the memory is the process's committed memory
    """Each limit read back, with its flags, before the start: a wrong one refuses the start, by its own word."""
    if back.get("memory_mb") != memory_mb:
        raise JobRefused("job_limit_not_set", f"memory limit asked {memory_mb} MB, read back {back.get('memory_mb')}")
    if back.get("kill_on_close") is not True or back.get("breakaway") is not False:
        raise JobRefused("job_limit_not_set", "the job does not end the server with the agent, or lets it break away")
    if back.get("one_process") is not True:
        raise JobRefused("process_limit_not_set", "the one-process limit did not read back")
    if back.get("cpu_rate") != cpu_rate or back.get("cpu_enabled") is not True or back.get("cpu_hard") is not True:
        raise JobRefused("cpu_limit_not_set", f"processor share asked {cpu_rate}, read back {back.get('cpu_rate')} with flags")


def _clean(api: Api, job: Any, proc: Optional[Proc], first: JobRefused) -> None:
    """Each step on its own: a failing step is noted in the first reason's detail and the next step still runs."""
    notes: List[str] = []
    maybe_running = False                        # a process not seen to end may still run: the first error says so (auditor-3 00:45:50Z, 2)
    if proc is not None and proc.thread_handle is not None:
        try:
            api.close(proc.thread_handle)
        except Exception as ex:                  # noqa: BLE001
            notes.append(f"closing thread_handle raised {type(ex).__name__}")
        proc.thread_handle = None
    if proc is not None:
        try:
            if not api.end_process(proc):
                notes.append("the process was not seen to have ended")
                maybe_running = True
        except Exception as ex:                  # noqa: BLE001
            notes.append(f"ending the process raised {type(ex).__name__}")
            maybe_running = True
        if proc.process_handle is not None:
            try:
                api.close(proc.process_handle)
            except Exception as ex:              # noqa: BLE001
                notes.append(f"closing process_handle raised {type(ex).__name__}")
            proc.process_handle = None
    if job is not None:
        try:
            api.close(job)
        except Exception as ex:                  # noqa: BLE001
            notes.append(f"closing the job raised {type(ex).__name__}")
    if maybe_running:
        first.maybe_running = True
    if notes:
        first.args = (first.args[0] + " | cleanup: " + "; ".join(notes),)


# Windows says a program may not start by its own rules: group policy (1260), application control (4551, 577), a virus scanner
# (225, 226). Not a fault of the server; the word says so, and the server decides on new tries (auditor 01:52:23Z).
POLICY_CODES = frozenset({1260, 4551, 225, 226, 577})   # 577 = ERROR_INVALID_IMAGE_HASH (auditor 01:54:06Z)


def create_word(winerror) -> str:
    """The word for a failed CreateProcess: blocked_by_policy for the four policy numbers, else server_not_started."""
    return "blocked_by_policy" if winerror in POLICY_CODES else "server_not_started"


def start_in_job(api: Api, cmd: List[str], env_block: str, container_sid: str, memory_mb: int, cpu_rate: int) -> Dict[str, Any]:
    """Starts one server in its container and in a job with the limits above. Returns {"job", "process"}: the process is
    running and the caller owns both. Raises JobRefused, with the first reason, and everything closed."""
    job: Any = None
    proc: Optional[Proc] = None
    try:
        check_asked(memory_mb, cpu_rate, container_sid)   # inside the try: a refused figure releases the output too
        job = _step("job_limit_not_set", "creating the job", api.create_job)
        if job is None:
            raise JobRefused("job_limit_not_set", "the job was not made")
        _step("job_limit_not_set", "setting the memory and basic limits", lambda: api.set_basic_limits(job, memory_mb))
        _step("cpu_limit_not_set", "setting the processor share", lambda: api.set_cpu_limit(job, cpu_rate))
        back = _step("job_limit_not_set", "reading the limits back", lambda: api.read_limits(job))
        if not isinstance(back, dict):
            raise JobRefused("job_limit_not_set", "no limits came back from the job")
        check_limits(back, memory_mb, cpu_rate)
        try:
            proc = api.create_suspended(cmd, env_block, container_sid)
        except JobRefused:
            raise
        except Exception as ex:                  # any other error is the word too, as _step gives it (auditor 01:54:06Z, 01:54:13Z)
            raise JobRefused(create_word(getattr(ex, "winerror", None)), f"creating the process raised {type(ex).__name__}") from ex
        if proc is None:
            raise JobRefused("server_not_started", "the process was not made")
        seen = _step("container_not_set", "reading the container back", lambda: api.container_of(proc))
        if seen != container_sid:
            raise JobRefused("container_not_set", "the process does not run in the server's container")
        if not _step("assign_failed", "assigning to the job", lambda: api.assign(job, proc)):
            raise JobRefused("assign_failed", "the process was not assigned")
        if not _step("assign_failed", "reading the job back", lambda: api.in_job(job, proc)):
            raise JobRefused("assign_failed", "the process is not in the job on read back")
        if not _step("server_not_started", "resuming", lambda: api.resume(proc)):
            raise JobRefused("server_not_started", "the resume answered no")
        _step("server_not_started", "closing the thread handle", lambda: api.close(proc.thread_handle))
        proc.thread_handle = None                                         # closed once: never closed again by a clearing
        return {"job": job, "process": proc}
    except JobRefused as first:
        _release(api)
        _clean(api, job, proc, first)
        raise
    except BaseException as ex:                  # an interrupt: the same clearing, then it goes on; the mark is carried over (auditor-3 00:48:12Z)
        _release(api)
        interrupted = JobRefused("server_not_started", f"interrupted by {type(ex).__name__}")
        _clean(api, job, proc, interrupted)
        if getattr(interrupted, "maybe_running", False):
            ex.maybe_running = True
        raise


def _release(api: Api) -> None:
    """The pipe's write end is closed on every refused start, also one that never reached the process."""
    try:
        api.release_output()
    except Exception:                            # noqa: BLE001 -- the clearing goes on
        pass
