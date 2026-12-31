"""The wiring (win_launcher.py): the fourteen steps built from the pieces; the Launcher with every argument set; a missing one
is loud. Pure: any machine."""
import pytest

from meshembed_node import win_launcher as L
from meshembed_node import win_start_server as S

pytestmark = pytest.mark.unit


def _pieces():
    names = L.ARGS_REQUIRED
    return {n: (lambda *a, **k: None) for n in names}


def test_the_fourteen_steps_are_built_in_the_pages_order():
    steps = L.build_steps(_pieces())
    assert tuple(steps) == S.STEP_ORDER and len(steps) == 14


def test_a_missing_piece_is_loud_not_a_silent_step():
    pieces = _pieces()
    del pieces["start_in_job"]
    with pytest.raises(TypeError):
        L.build_steps(pieces)


def test_the_launcher_has_every_argument_set_and_a_missing_one_is_loud():
    f = lambda *a, **k: None
    args = dict(start_server=f, end_server=f, server_gone=f, clear=f, verify=f, look=f,
                release=f, take_number=f, health=f, stop_keeping=f, clock=lambda: 0.0, mono=lambda: 0.0,
                start_rate=f)
    launcher = L.build_launcher(**args)
    assert launcher._release is f and launcher._take is f and launcher._health is f and launcher._stop_keeping is f
    for name in list(args):
        bad = dict(args)
        bad[name] = None
        with pytest.raises(TypeError):
            L.build_launcher(**bad)


class _Proc:
    def __init__(self, h):
        self.process_handle = h


class _Reader:
    def __init__(self, ends=True):
        self.failed = False
        self._ends = ends

    def ended(self, timeout=0.0):
        return self._ends


class _File:
    """A file object: it closes itself (auditor-3 02:02:45Z, 1); the close records its name."""
    def __init__(self, name, log, fail=False):
        self.name, self.log, self.fail = name, log, fail

    def close(self):
        self.log.append(self.name)
        if self.fail:
            raise OSError(self.name)


def test_a_start_handle_is_released_once_each_thing_once_and_the_reader_is_not_closed():
    from meshembed_node import win_launcher as WL
    closed = []
    h = WL.StartHandle(job="j", process=_Proc("ph"), files=[_File("f1", closed)], pipe_end="e", reader=_Reader(ends=True))
    h.release_once(closed.append)
    h.release_once(closed.append)
    assert closed == ["f1", "e", "ph", "j"] and h.released is True


def test_the_pipe_end_stays_open_when_its_reader_does_not_end():
    from meshembed_node import win_launcher as WL
    closed = []
    h = WL.StartHandle(job="j", process=_Proc("ph"), pipe_end="e", reader=_Reader(ends=False))
    h.release_once(closed.append, reader_wait_s=0.0)
    assert "e" not in closed and closed == ["ph", "j"]


def test_every_close_is_attempted_and_the_first_error_is_raised_at_the_end():
    from meshembed_node import win_launcher as WL
    tried = []

    def close(thing):
        tried.append(thing)
        if thing == "ph":
            raise OSError("first")
    h = WL.StartHandle(job="j", process=_Proc("ph"), files=[_File("f1", tried, fail=True), _File("f2", tried)])
    with pytest.raises(OSError):
        h.release_once(close)
    assert tried == ["f1", "f2", "ph", "j"], "all tried, the first error raised"


def test_a_dead_reader_counts_as_gone_until_the_end_is_asked_then_the_process_alone_answers():
    from meshembed_node import win_launcher as WL

    class Dead:
        failed = True
    h = WL.StartHandle(job="j", reader=Dead())
    assert WL.server_gone_or_dead_reader(lambda handle: False, h) is True, "dead reader, living process, end not asked: ended"
    h.mark_ending()
    assert WL.server_gone_or_dead_reader(lambda handle: False, h) is False, "the end is asked: only the process answers"
    assert WL.server_gone_or_dead_reader(lambda handle: True, h) is True
