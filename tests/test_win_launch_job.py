"""The Windows launcher's second piece: the job and the start, as an order of calls (a fake API; runs on any machine)."""
import pytest

from meshembed_node import win_launch_job as J

pytestmark = pytest.mark.unit

MEM, CPU, SID = 1500, 2500, "S-1-15-2-1-2-3-4-5-6-7"


class Proc:
    def __init__(self):
        self.process_handle = "ph"
        self.thread_handle = "th"


class FakeApi:
    def __init__(self, *, back=None, job_none=False, raise_at=None, proc_none=False, container=SID,
                 assign_ok=True, in_job_ok=True, resume_ok=True, end_ok=True, end_raises=False):
        self.calls, self.closed = [], []
        self.back = back if back is not None else {"memory_mb": MEM, "one_process": True, "kill_on_close": True,
                                                    "breakaway": False, "cpu_enabled": True, "cpu_hard": True, "cpu_rate": CPU}
        self.job_none, self.raise_at, self.proc_none = job_none, raise_at, proc_none
        self.container, self.assign_ok, self.in_job_ok, self.resume_ok = container, assign_ok, in_job_ok, resume_ok
        self.end_ok, self.end_raises = end_ok, end_raises

    def _maybe_raise(self, name):
        self.calls.append(name)
        if self.raise_at == name:
            raise OSError(f"{name} failed")

    def create_job(self):
        self._maybe_raise("create_job")
        return None if self.job_none else "job"

    def set_basic_limits(self, job, memory_mb):
        self._maybe_raise("set_basic_limits")

    def set_cpu_limit(self, job, cpu_rate):
        self._maybe_raise("set_cpu_limit")

    def read_limits(self, job):
        self._maybe_raise("read_limits")
        return dict(self.back)

    def create_suspended(self, cmd, env_block, container_sid):
        self._maybe_raise("create_suspended")
        return None if self.proc_none else Proc()

    def container_of(self, proc):
        self._maybe_raise("container_of")
        return self.container

    def assign(self, job, proc):
        self._maybe_raise("assign")
        return self.assign_ok

    def in_job(self, job, proc):
        self._maybe_raise("in_job")
        return self.in_job_ok

    def resume(self, proc):
        self._maybe_raise("resume")
        return self.resume_ok

    def end_process(self, proc):
        self.calls.append("end_process")
        if self.end_raises:
            raise OSError("end failed")
        return self.end_ok

    def close(self, handle):
        self.closed.append(handle)
        self.calls.append("close")

    def release_output(self):
        self.calls.append("release_output")
        self.released = getattr(self, "released", 0) + 1


def _start(api, **kw):
    return J.start_in_job(api, ["server.exe"], "block", kw.pop("sid", SID), kw.pop("mem", MEM), kw.pop("cpu", CPU))


# --- the order, and the good start
def test_the_order_is_limits_read_back_then_container_then_assign_then_resume():
    api = FakeApi()
    out = _start(api)
    assert api.calls == ["create_job", "set_basic_limits", "set_cpu_limit", "read_limits", "create_suspended", "container_of",
                         "assign", "in_job", "resume", "close"]
    assert out["job"] == "job" and api.closed == ["th"], "the thread handle closed after a good start; the process handle kept"


# --- A1: the container, read back from the process
def test_a_process_not_in_the_container_is_container_not_set_and_ended():
    api = FakeApi(container=None)
    with pytest.raises(J.JobRefused) as ex:
        _start(api)
    assert ex.value.word == "container_not_set"
    assert "assign" not in api.calls and "resume" not in api.calls
    assert "end_process" in api.calls and api.closed[-1] == "job"


# --- A2: kill on close and no breakaway, read back
def test_a_job_that_does_not_end_the_server_with_the_agent_is_job_limit_not_set():
    api = FakeApi(back={"memory_mb": MEM, "one_process": True, "kill_on_close": False, "breakaway": False,
                        "cpu_enabled": True, "cpu_hard": True, "cpu_rate": CPU})
    with pytest.raises(J.JobRefused) as ex:
        _start(api)
    assert ex.value.word == "job_limit_not_set" and "create_suspended" not in api.calls


def test_a_job_that_lets_the_server_break_away_is_job_limit_not_set():
    api = FakeApi(back={"memory_mb": MEM, "one_process": True, "kill_on_close": True, "breakaway": True,
                        "cpu_enabled": True, "cpu_hard": True, "cpu_rate": CPU})
    with pytest.raises(J.JobRefused) as ex:
        _start(api)
    assert ex.value.word == "job_limit_not_set"


# --- A3: the processor share is a cap only with its flags
@pytest.mark.parametrize("flags", [{"cpu_enabled": False, "cpu_hard": True}, {"cpu_enabled": True, "cpu_hard": False}])
def test_a_rate_without_its_flags_is_cpu_limit_not_set(flags):
    back = {"memory_mb": MEM, "one_process": True, "kill_on_close": True, "breakaway": False, "cpu_rate": CPU, **flags}
    with pytest.raises(J.JobRefused) as ex:
        _start(FakeApi(back=back))
    assert ex.value.word == "cpu_limit_not_set"


def test_a_processor_rate_not_read_back_is_cpu_limit_not_set():
    back = {"memory_mb": MEM, "one_process": True, "kill_on_close": True, "breakaway": False,
            "cpu_enabled": True, "cpu_hard": True, "cpu_rate": 0}
    with pytest.raises(J.JobRefused) as ex:
        _start(FakeApi(back=back))
    assert ex.value.word == "cpu_limit_not_set"


def test_the_one_process_limit_not_read_back_is_process_limit_not_set():
    back = {"memory_mb": MEM, "one_process": False, "kill_on_close": True, "breakaway": False,
            "cpu_enabled": True, "cpu_hard": True, "cpu_rate": CPU}
    with pytest.raises(J.JobRefused) as ex:
        _start(FakeApi(back=back))
    assert ex.value.word == "process_limit_not_set"


# --- A4: two handles from the creation, both closed on every way out
def test_a_refused_start_closes_the_process_handle_and_the_thread_handle_and_the_job():
    api = FakeApi(assign_ok=False)
    with pytest.raises(J.JobRefused):
        _start(api)
    assert set(api.closed) == {"ph", "th", "job"}


# --- B5: a Windows call that raises becomes that step's word
@pytest.mark.parametrize("step,word", [("create_job", "job_limit_not_set"), ("set_basic_limits", "job_limit_not_set"),
                                       ("set_cpu_limit", "cpu_limit_not_set"),
                                       ("read_limits", "job_limit_not_set"), ("create_suspended", "server_not_started"),
                                       ("container_of", "container_not_set"), ("assign", "assign_failed"),
                                       ("in_job", "assign_failed"), ("resume", "server_not_started")])
def test_a_raising_call_is_its_steps_word_not_a_bare_error(step, word):
    with pytest.raises(J.JobRefused) as ex:
        _start(FakeApi(raise_at=step))
    assert ex.value.word == word and "raised" in str(ex.value)


# --- B6: no job, no start
def test_a_job_not_made_is_refused_and_nothing_starts():
    api = FakeApi(job_none=True)
    with pytest.raises(J.JobRefused) as ex:
        _start(api)
    assert ex.value.word == "job_limit_not_set" and "create_suspended" not in api.calls


# --- B7: resume answers yes or no; a no is a refusal and the server is ended
def test_a_resume_that_answers_no_is_server_not_started_and_the_server_is_ended():
    api = FakeApi(resume_ok=False)
    with pytest.raises(J.JobRefused) as ex:
        _start(api)
    assert ex.value.word == "server_not_started" and "end_process" in api.calls


# --- B8: the cleanup step by step, the first reason kept
def test_an_end_that_raises_still_closes_every_handle_and_keeps_the_first_reason():
    api = FakeApi(assign_ok=False, end_raises=True)
    with pytest.raises(J.JobRefused) as ex:
        _start(api)
    assert ex.value.word == "assign_failed"
    assert set(api.closed) == {"ph", "th", "job"}
    assert "ending the process raised" in str(ex.value)


def test_a_process_not_seen_to_end_is_said_in_the_detail():
    api = FakeApi(assign_ok=False, end_ok=False)
    with pytest.raises(J.JobRefused) as ex:
        _start(api)
    assert "not seen to have ended" in str(ex.value) and ex.value.word == "assign_failed"


# --- B9: the asked figures are checked before anything is made
@pytest.mark.parametrize("mem", [None, 0, -1, "1500", True, 1.5])
def test_a_memory_figure_that_is_not_a_whole_number_above_zero_is_refused(mem):
    with pytest.raises(J.JobRefused) as ex:
        _start(FakeApi(), mem=mem)
    assert ex.value.word == "job_limit_not_set"


@pytest.mark.parametrize("cpu", [None, 0, 10001, "2500", True])
def test_a_processor_rate_outside_one_to_ten_thousand_is_refused(cpu):
    with pytest.raises(J.JobRefused) as ex:
        _start(FakeApi(), cpu=cpu)
    assert ex.value.word == "cpu_limit_not_set"


@pytest.mark.parametrize("sid", [None, "", "not-a-sid"])
def test_a_missing_container_sid_is_refused_before_anything_is_made(sid):
    api = FakeApi()
    with pytest.raises(J.JobRefused) as ex:
        _start(api, sid=sid)
    assert ex.value.word == "container_not_set" and [c for c in api.calls if c != "release_output"] == []


def test_a_read_back_that_gives_nothing_is_job_limit_not_set():
    class NoneBack(FakeApi):
        def read_limits(self, job):
            self.calls.append('read_limits')
            return None
    api = NoneBack()
    with pytest.raises(J.JobRefused) as ex:
        _start(api)
    assert ex.value.word == 'job_limit_not_set' and 'create_suspended' not in api.calls


# ---- A1 (rev 4): the thread handle is closed once and the proc no longer holds its number
def test_after_a_good_start_the_thread_handle_is_none_and_is_closed_once():
    api = FakeApi()
    out = _start(api)
    assert out["process"].thread_handle is None
    assert api.closed.count("th") == 1


def test_a_refused_start_closes_each_handle_once_and_clears_them():
    api = FakeApi(assign_ok=False)
    with pytest.raises(J.JobRefused):
        _start(api)
    assert api.closed.count("th") == 1 and api.closed.count("ph") == 1


# ---- A4 (rev 4): the processor share has its own word; the memory and the basic limits have theirs
def test_a_failed_processor_share_is_cpu_limit_not_set_and_the_memory_is_not_blamed():
    api = FakeApi(raise_at="set_cpu_limit")
    with pytest.raises(J.JobRefused) as ex:
        _start(api)
    assert ex.value.word == "cpu_limit_not_set"


def test_a_failed_memory_limit_is_job_limit_not_set():
    api = FakeApi(raise_at="set_basic_limits")
    with pytest.raises(J.JobRefused) as ex:
        _start(api)
    assert ex.value.word == "job_limit_not_set"


# ---- A2 (rev 4): a close that Windows refuses is reported in the detail, and the clearing goes on
def test_a_close_that_raises_is_said_in_the_detail_and_the_other_handles_still_close():
    class BadClose(FakeApi):
        def close(self, handle):
            self.closed.append(handle)
            if handle == "job":
                raise OSError("CloseHandle refused")
    api = BadClose(assign_ok=False)
    with pytest.raises(J.JobRefused) as ex:
        _start(api)
    assert ex.value.word == "assign_failed" and "closing the job raised" in str(ex.value)
    assert "ph" in api.closed and "th" in api.closed


# ---- auditor-3 21:19:28Z A1: the write end is closed on EVERY refused start, also one that never reached the process
def test_a_refused_limit_releases_the_output_once_and_never_starts_a_process():
    api = FakeApi(raise_at="set_basic_limits")
    with pytest.raises(J.JobRefused):
        _start(api)
    assert getattr(api, "released", 0) == 1
    assert "create_suspended" not in api.calls


def test_a_refused_start_after_the_process_releases_the_output_once_too():
    api = FakeApi(assign_ok=False)
    with pytest.raises(J.JobRefused):
        _start(api)
    assert getattr(api, "released", 0) == 1


def test_a_refused_figure_releases_the_output_and_starts_nothing():
    api = FakeApi()
    with pytest.raises(J.JobRefused) as ex:
        J.start_in_job(api, ["server.exe"], "block", SID, 0, CPU)
    assert ex.value.word == "job_limit_not_set"
    assert getattr(api, "released", 0) == 1 and [c for c in api.calls if c != "release_output"] == []


# ---- auditor-3 00:48:12Z, A2: a process not seen to end is maybe_running on the error that comes out, both ways
def test_end_process_answering_false_gives_maybe_running_on_the_error():
    api = FakeApi(container=None, end_ok=False)
    with pytest.raises(J.JobRefused) as ex:
        _start(api)
    assert getattr(ex.value, "maybe_running", False) is True


def test_end_process_raising_gives_maybe_running_on_the_error():
    api = FakeApi(container=None, end_raises=True)
    with pytest.raises(J.JobRefused) as ex:
        _start(api)
    assert getattr(ex.value, "maybe_running", False) is True


def test_an_ended_process_gives_no_maybe_running():
    api = FakeApi(container=None, end_ok=True)
    with pytest.raises(J.JobRefused) as ex:
        _start(api)
    assert getattr(ex.value, "maybe_running", False) is False
