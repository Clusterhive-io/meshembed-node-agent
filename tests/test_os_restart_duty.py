"""OS-UPDATE-RESTARTS-AGENT, the minute thread (auditor-3 00:20:35Z, item 5) and the leave's exit code (item 6-7).
Everything is injected: no systemd, no /proc of ours, no real state file."""
from __future__ import annotations

import json
import threading

import pytest

from meshembed_node import os_restart_duty as RD
from meshembed_node import worker as W

pytestmark = pytest.mark.unit

LIBS_STALE = {"pid": 4242, "stale": True, "at": 1000}


@pytest.fixture(autouse=True)
def _fresh_leave(monkeypatch):
    monkeypatch.setitem(RD._leave, "ours", False)
    monkeypatch.setitem(RD._leave, "cancelled", False)


class Clock:
    def __init__(self, t): self.t = t
    def __call__(self): return self.t


def _duty(tmp_path, *, clock, quiet=True, sign=True, drain=None, maps_calls=None):
    drain = drain or threading.Event()
    def read_maps():
        if maps_calls is not None:
            maps_calls.append(1)
        return "x"
    duty = RD.Duty(drain=drain, quiet=lambda: quiet, paused=lambda: False, systemd=lambda: True,
                   platform_ok=lambda: True, read_maps=read_maps,
                   read_libs=lambda: dict(LIBS_STALE, pid=4242, at=clock.t),
                   chat_pid=lambda: 4242, state_path=tmp_path / "os_restart.json", now=clock)
    return duty, drain


def _sign(monkeypatch):
    monkeypatch.setattr(RD.libs_stale, "stale_library_loaded", lambda text: True)


def test_a_quiet_restart_saves_the_state_before_the_drain_and_leaves_with_4(tmp_path, monkeypatch):
    _sign(monkeypatch)
    clock = Clock(10_000.0)
    duty, drain = _duty(tmp_path, clock=clock)
    assert duty.minute() == "wait"                       # the sign is seen; it has not stood 30 min
    assert not drain.is_set()
    clock.t += 1801
    saved_before_drain = []
    real_set = drain.set
    drain.set = lambda: (saved_before_drain.append(json.loads((tmp_path / "os_restart.json").read_text())), real_set())
    assert duty.minute() == "restart"
    assert drain.is_set() and saved_before_drain, "the drain is set only after the save"
    assert json.loads((tmp_path / "os_restart.json").read_text())["last_restart"] == clock.t
    assert RD.leave_wanted() and RD.exit_code() == 4


def test_no_quiet_moment_no_restart_and_no_drain(tmp_path, monkeypatch):
    _sign(monkeypatch)
    clock = Clock(10_000.0)
    duty, drain = _duty(tmp_path, clock=clock, quiet=False)
    duty.minute()
    clock.t += 3600
    assert duty.minute() == "wait" and not drain.is_set() and not RD.leave_wanted()
    assert RD.exit_code() == 0


def test_a_failed_save_means_no_restart(tmp_path, monkeypatch):
    _sign(monkeypatch)
    monkeypatch.setattr(RD.OC, "save_state", lambda path, state: False)
    clock = Clock(10_000.0)
    duty, drain = _duty(tmp_path, clock=clock)
    duty.minute()
    clock.t += 1801
    assert duty.minute() == "none" and not drain.is_set() and not RD.leave_wanted()


def test_the_sign_is_read_once_an_hour_not_every_minute(tmp_path, monkeypatch):
    _sign(monkeypatch)
    clock = Clock(10_000.0)
    calls = []
    duty, _ = _duty(tmp_path, clock=clock, maps_calls=calls, quiet=False)   # no restart here: only the hourly look
    for _ in range(5):
        duty.minute()
        clock.t += 60
    assert len(calls) == 1
    clock.t += 3600
    duty.minute()
    assert len(calls) == 2


def test_the_state_is_read_once_and_kept_in_memory(tmp_path, monkeypatch):
    _sign(monkeypatch)
    clock = Clock(10_000.0)
    duty, _ = _duty(tmp_path, clock=clock)
    duty.minute()
    (tmp_path / "os_restart.json").write_text('{"first_sign": 1}')          # changed on disk after the one read
    clock.t += 60
    duty.minute()
    assert duty.state.get("first_sign") == 10_000.0                       # the in-memory state is what counts


def test_first_signal_during_our_leave_counts_as_the_first_and_sets_0(tmp_path, monkeypatch):
    _sign(monkeypatch)
    clock = Clock(10_000.0)
    duty, _ = _duty(tmp_path, clock=clock)
    duty.minute()
    clock.t += 1801
    duty.minute()
    assert RD.exit_code() == 4
    assert RD.take_first_signal() is True                # the first signal: the code goes back to 0
    assert RD.exit_code() == 0
    assert RD.take_first_signal() is False               # the second one ends it at once (the signal handler's rule)


def test_drain_watchdog_exits_with_the_leave_code(monkeypatch):
    codes = []
    class _Cfg: backend_url, node_id, api_key = "http://x", "n", "k"
    W._drain_watchdog(_Cfg(), 0, _exit=codes.append, code=4)
    assert codes == [4]


def test_exit_after_drain_uses_the_leave_code(monkeypatch):
    codes = []
    monkeypatch.setitem(RD._leave, "ours", True)
    W.exit_after_drain(_exit=codes.append)
    assert codes == [4]


def test_exit_after_drain_is_0_when_no_leave_is_ours(monkeypatch):
    codes = []
    W.exit_after_drain(_exit=codes.append)
    assert codes == [0]


# --- auditor-3 00:27:16Z mends: the watchdog with the drain, the rollback of a failed save, the fresh look before a
# restart, the leave's wait, the real signal handler, the loading check, the code asked when the watchdog fires ---

import signal as _signal
from meshembed_node import split_handoff as _sh


def test_on_drain_runs_with_the_drain_and_not_on_a_wait(tmp_path, monkeypatch):
    _sign(monkeypatch)
    clock = Clock(10_000.0)
    calls = []
    duty, drain = _duty(tmp_path, clock=clock)
    duty.on_drain = lambda: calls.append(drain.is_set())
    duty.minute()
    assert calls == []                                    # a wait starts nothing
    clock.t += 1801
    duty.minute()
    assert calls == [True]                                # the drain is set when it is called


def test_a_failed_save_goes_back_to_the_saved_state_and_the_next_minute_saves(tmp_path, monkeypatch):
    _sign(monkeypatch)
    clock = Clock(10_000.0)
    duty, drain = _duty(tmp_path, clock=clock)
    duty.minute()                                         # first_sign saved
    clock.t += 1801
    fail = [True]
    real_save = RD.OC.save_state
    monkeypatch.setattr(RD.OC, "save_state", lambda p, s: (not fail.pop()) and real_save(p, s) if fail else real_save(p, s))
    assert duty.minute() == "none" and not drain.is_set()
    assert duty.state == duty.saved                       # memory went back: no last_restart from the failed save
    assert duty.minute() == "restart" and drain.is_set()  # the next minute tries again, and this time it saves
    assert json.loads((tmp_path / "os_restart.json").read_text())["last_restart"] == clock.t


def test_the_look_is_read_again_right_before_a_restart(tmp_path, monkeypatch):
    _sign(monkeypatch)
    clock = Clock(10_000.0)
    calls = []
    duty, _ = _duty(tmp_path, clock=clock, maps_calls=calls)
    duty.minute()
    clock.t += 1801
    assert len(calls) == 1
    duty.minute()
    assert len(calls) == 2                                # hourly look not due, but the restart decision re-reads it


def test_leave_waits_for_the_answer_thread_that_ends_after_a_moment(monkeypatch):
    class Thread:
        def __init__(self): self.joined = []; self.alive = True
        def is_alive(self): return self.alive
        def join(self, timeout=None): self.joined.append(timeout); self.alive = False
    t = Thread()
    monkeypatch.setattr(W, "_SERVE_THREAD", t)
    monkeypatch.setitem(RD._leave, "ours", True)
    monkeypatch.setattr(W, "_RESTART", threading.Event())
    W._os_restart_leave(object())
    assert t.joined == [120.0]


def test_leave_does_nothing_when_the_owner_restarts(monkeypatch):
    class Thread:
        def is_alive(self): return True
        def join(self, timeout=None): raise AssertionError("must not wait")
    monkeypatch.setattr(W, "_SERVE_THREAD", Thread())
    monkeypatch.setitem(RD._leave, "ours", True)
    ev = threading.Event(); ev.set()
    monkeypatch.setattr(W, "_RESTART", ev)
    W._os_restart_leave(object())                         # returns, no join


def test_the_real_signal_handler_takes_the_first_signal_of_our_leave(monkeypatch):
    monkeypatch.setattr(W, "_DRAIN", threading.Event())
    W._DRAIN.set()
    monkeypatch.setitem(RD._leave, "ours", True)
    monkeypatch.setitem(RD._leave, "cancelled", False)
    started = []
    monkeypatch.setattr(W, "_drain_watchdog", lambda cfg, grace, **kw: started.append(grace))
    old = _signal.getsignal(_signal.SIGTERM)
    try:
        W._install_drain_handlers(cfg=object())
        handler = _signal.getsignal(_signal.SIGTERM)
        handler(_signal.SIGTERM, None)                    # the first: no exit, code back to 0, the ordinary watchdog starts
        assert RD.exit_code() == 0 and started == [W.DRAIN_GRACE_S]
        with pytest.raises(SystemExit):                   # the second one ends it at once
            handler(_signal.SIGTERM, None)
    finally:
        _signal.signal(_signal.SIGTERM, old)


def test_loading_is_not_quiet(monkeypatch):
    class Duty:
        def loading(self): return True
    monkeypatch.setattr(W, "_SERVE_DUTY", Duty())
    monkeypatch.setattr(_sh, "split_running", lambda: False)
    monkeypatch.setattr(W, "_HELD", {})
    monkeypatch.setitem(W._DELEGATED, "tag", None)
    assert W._os_restart_quiet() is False
    monkeypatch.setattr(W, "_SERVE_DUTY", None)
    assert W._os_restart_quiet() is True


def test_the_watchdog_asks_for_the_code_when_it_fires():
    codes = []
    class _Cfg: backend_url, node_id, api_key = "http://x", "n", "k"
    code = {"v": 4}
    W._drain_watchdog(_Cfg(), 0, _exit=codes.append, code=lambda: code["v"])
    assert codes == [4]
    code["v"] = 0
    codes.clear()
    W._drain_watchdog(_Cfg(), 0, _exit=codes.append, code=lambda: code["v"])
    assert codes == [0]


def test_the_signal_takes_the_leave_lock_in_the_thread_that_holds_it(monkeypatch):
    """auditor-3 00:33:37Z: a SIGTERM runs on the main thread, which may already hold the leave lock; with a plain Lock
    this waits for ever. With an RLock the same thread gets it back."""
    monkeypatch.setitem(RD._leave, "ours", True)
    monkeypatch.setitem(RD._leave, "cancelled", False)
    with RD._leave_lock:
        assert RD.take_first_signal() is True
        assert RD.exit_code() == 0
