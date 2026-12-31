"""start_server's frame (pure): the table of one failing step per test, the stop asked before each step, the time before the
process, partial undo, maybe_running, the list checked first, an undo's failure logged by name. Any machine."""
import logging

import pytest

from meshembed_node import win_start_server as S
from meshembed_node.win_launch_plan import LaunchRefused

pytestmark = pytest.mark.unit

WORDS = {"processor": "cpu_unsupported", "socket_length": "socket_path_too_long", "links": "rights_not_set",
         "socket_folder": "socket_folder_not_made", "model": "model_not_staged", "files": "runtime_sum_wrong",
         "container": "container_not_set", "temp_env": "environment_not_clean", "rights": "rights_not_set",
         "limits": "model_too_big", "command_line": "plan_refused", "pipe": "server_not_started",
         "start": "server_not_started"}


class _Stop(Exception):
    pass


def _build(fail_at=None, stop_at=None):
    calls = []
    steps = {}
    for name in S.STEP_ORDER:
        def action(state, name=name):
            calls.append(("do", name))
            if name == fail_at:
                raise LaunchRefused(WORDS[name], "this step fails")
            return name

        def undo(state, name=name):
            calls.append(("undo", name))
        steps[name] = (action, undo)
    flags = {"n": 0}

    def still():
        flags["n"] += 1
        return not (stop_at is not None and flags["n"] == stop_at)
    return steps, calls, still


def _run(steps, still, seconds=3600):
    return S.run(steps, {}, still_wanted=still, seconds_left=lambda: seconds, not_wanted_exc=_Stop)


@pytest.mark.parametrize("fail_at", [n for n in S.STEP_ORDER if n not in ("stop_and_time",)])
def test_a_failing_step_gives_its_word_undoes_the_earlier_in_reverse_once_and_calls_nothing_after(fail_at):
    steps, calls, still = _build(fail_at=fail_at)
    with pytest.raises(LaunchRefused) as ex:
        _run(steps, still)
    assert ex.value.word == WORDS[fail_at]
    idx = S.STEP_ORDER.index(fail_at)
    assert [n for k, n in calls if k == "undo"] == list(reversed(S.STEP_ORDER[:idx]))
    assert [n for k, n in calls if k == "do"] == list(S.STEP_ORDER[:idx + 1])


@pytest.mark.parametrize("stop_at", range(1, len(S.STEP_ORDER) + 1))
def test_a_stop_before_any_step_takes_the_same_road_with_no_refusal(stop_at):
    steps, calls, still = _build(stop_at=stop_at)
    with pytest.raises(_Stop):
        _run(steps, still)
    idx = stop_at - 1
    assert [n for k, n in calls if k == "undo"] == list(reversed(S.STEP_ORDER[:idx]))


def test_the_whole_order_runs_when_nothing_fails():
    steps, calls, still = _build()
    _run(steps, still)
    assert [n for k, n in calls if k == "do"] == list(S.STEP_ORDER) and not [1 for k, _ in calls if k == "undo"]


def test_the_time_is_asked_before_the_process_is_made():
    steps, calls, still = _build()
    with pytest.raises(LaunchRefused) as ex:
        S.run(steps, {}, still_wanted=still, seconds_left=lambda: 30, not_wanted_exc=_Stop)
    assert ex.value.word == "plan_expires_too_soon"
    assert "start" not in [n for k, n in calls if k == "do"], "no process is made with less than a minute left"


def test_a_step_that_fails_part_way_gives_back_what_it_registered_before_it_failed():
    undone = []
    steps, calls, still = _build()

    def files_action(state):
        for i in range(5):
            if i == 2:
                raise LaunchRefused("runtime_sum_wrong", "the third fails")
            state.setdefault("_partial", []).append(lambda st, i=i: undone.append(i))
        return "files"
    steps["files"] = (files_action, steps["files"][1])
    with pytest.raises(LaunchRefused):
        _run(steps, still)
    assert undone == [1, 0], "the two made before the third, in reverse, each once"


def test_a_process_not_seen_gone_is_carried_on_the_error_as_maybe_running():
    steps, calls, still = _build(fail_at="start")

    def pipe_undo(state):
        return False                                       # a completed step's undo: the thing is not seen gone
    steps["pipe"] = (steps["pipe"][0], pipe_undo)
    with pytest.raises(LaunchRefused) as ex:
        _run(steps, still)
    assert getattr(ex.value, "maybe_running", False) is True


def test_nothing_not_seen_gone_gives_maybe_running_false():
    steps, calls, still = _build(fail_at="start")
    with pytest.raises(LaunchRefused) as ex:
        _run(steps, still)
    assert getattr(ex.value, "maybe_running", False) is False


def test_a_missing_or_unknown_step_is_a_fault_before_the_first_step():
    steps, calls, still = _build()
    del steps["pipe"]
    steps["extra"] = steps["start"]
    with pytest.raises(LaunchRefused) as ex:
        _run(steps, still)
    assert ex.value.word == "server_not_started"
    assert calls == [], "nothing is done when the list is not the page's"


def test_an_undo_that_fails_is_one_log_line_with_the_step_and_error_names_only(caplog):
    steps, calls, still = _build(fail_at="start")

    def bad_undo(state):
        raise OSError("secret text must not appear")
    steps["pipe"] = (steps["pipe"][0], bad_undo)
    with caplog.at_level(logging.WARNING, logger="meshembed.win_start_server"):
        with pytest.raises(LaunchRefused):
            _run(steps, still)
    lines = [r.getMessage() for r in caplog.records if "undo of step" in r.getMessage()]
    assert len(lines) == 1 and "pipe" in lines[0] and "OSError" in lines[0] and "secret" not in lines[0]


def test_a_step_that_succeeds_clears_its_parts_so_nothing_is_given_back_twice():
    undone = []
    steps, calls, still = _build(fail_at="start")

    def files_action(state):
        for i in range(3):
            state.setdefault("_partial", []).append(lambda st, i=i: undone.append(("file", i)))
        return "files"

    def files_undo(state):
        undone.append(("files-undo",))
    steps["files"] = (files_action, files_undo)
    with pytest.raises(LaunchRefused):
        _run(steps, still)
    assert undone.count(("file", 0)) == 0 and undone.count(("files-undo",)) == 1, "the files are given back once, by their step"


def test_a_step_that_makes_parts_and_has_no_undo_is_a_fault_of_ours():
    steps, calls, still = _build()

    def bad_action(state):
        state.setdefault("_partial", []).append(lambda st: None)
        return "x"
    steps["files"] = (bad_action, None)
    with pytest.raises(LaunchRefused) as ex:
        _run(steps, still)
    assert ex.value.word == "server_not_started"


def test_a_maybe_running_raised_inside_a_step_survives_the_frame_as_true():
    """red first (auditor-3 00:45:50Z, 3): the frame must not turn a True from inside into False."""
    steps, calls, still = _build()

    def start_maybe(state):
        err = LaunchRefused("server_not_started", "the process was not seen to have ended")
        err.maybe_running = True
        raise err
    steps["start"] = (start_maybe, steps["start"][1])
    with pytest.raises(LaunchRefused) as ex:
        _run(steps, still)
    assert ex.value.maybe_running is True
