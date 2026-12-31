"""The output pipe's reader: the thread only; the keeping is OutputKeeper's. Pure: any machine."""
import pytest

from meshembed_node import win_launch_watch as W
from meshembed_node import win_pipe_reader as R

pytestmark = pytest.mark.unit


def _feed(chunks):
    it = iter(chunks)

    def read(n):
        return next(it, b"")
    return read


def test_the_reader_ends_with_the_pipe_and_hands_every_chunk_to_the_keeper():
    k = W.OutputKeeper(keep_bytes=64)
    r = R.PipeReader(_feed([b"hello ", b"world"]), k)
    r.start()
    assert r.ended(2.0) and k.saw(b"world")


def test_after_the_keeper_stops_keeping_nothing_more_is_kept():
    k = W.OutputKeeper(keep_bytes=64)
    k.stop_keeping()
    r = R.PipeReader(_feed([b"secret words"]), k)
    r.start()
    assert r.ended(2.0) and not k.saw(b"secret")


def test_a_broken_pipe_ends_the_reader_quietly():
    def read(n):
        raise OSError("broken pipe")
    k = W.OutputKeeper(keep_bytes=64)
    r = R.PipeReader(read, k)
    r.start()
    assert r.ended(2.0)


def test_a_reader_that_fails_while_the_server_is_alive_must_end_the_server_and_logs_the_name_once(caplog):
    import logging
    def read(n):
        raise OSError("broken pipe")
    k = W.OutputKeeper(keep_bytes=64)
    with caplog.at_level(logging.WARNING, logger="meshembed.win_pipe_reader"):
        r = R.PipeReader(read, k)
        r.start()
        assert r.ended(2.0)
    assert R.must_end_server(r, process_alive=True) is True
    assert R.must_end_server(r, process_alive=False) is False, "nothing alive: nothing to end"
    lines = [m for m in caplog.messages if "output pipe reader failed" in m]
    assert len(lines) == 1 and "OSError" in lines[0] and "broken pipe" not in lines[0]


def test_a_reader_that_ends_with_the_pipe_does_not_end_a_live_server():
    k = W.OutputKeeper(keep_bytes=64)
    r = R.PipeReader(_feed([b"x"]), k)
    r.start()
    assert r.ended(2.0)
    assert R.must_end_server(r, process_alive=True) is False
