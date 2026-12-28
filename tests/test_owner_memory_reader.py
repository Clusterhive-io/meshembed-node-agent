"""OWNER-MEM reader (auditor-3 10:36:01Z): the owner's need is the COMPUTER's free memory, not the agent's own limit (membudget
.available_mb is the agent's room); a failed reading raises, and read_once logs it: no act, no count, the state as it was."""
import types

import pytest

from meshembed_node import membudget
from meshembed_node import owner_memory_duty as omd

pytestmark = pytest.mark.unit

GB = 1024 * 1024 * 1024


@pytest.fixture(autouse=True)
def _reset(monkeypatch):
    def clear():
        with omd._lock:
            omd._state.update({"acting": False, "rule": None, "rule_reserve": None, "last_pswpout": None, "run": 0,
                               "last_t": None, "plan_counted": None, "plan_done": set()})
        omd._level2["on"] = False
        omd._bound.update({"encoder": None, "duty": None, "llm": None})
    clear()
    monkeypatch.setattr(membudget, "pressure", lambda kind="memory": {})
    monkeypatch.setattr(omd, "_pswpout", lambda path=None: None)
    yield
    clear()


def _host(monkeypatch, available_gb):
    import psutil
    monkeypatch.setattr(psutil, "virtual_memory", lambda: types.SimpleNamespace(available=int(available_gb * GB)))


def test_our_own_limit_nearly_full_with_the_computer_free_is_no_owner_need(monkeypatch):
    """(a): the agent's limit has 700 MB left, the computer has 40 GB free: no act in ten reads."""
    _host(monkeypatch, 40)
    monkeypatch.setattr(membudget, "available_mb", lambda *a, **k: 700)      # the agent's own room: not the owner's need
    avail, _, _ = omd.default_reader()
    assert avail > 39 * 1024, "the reader reports the computer's free memory, not the agent's limit"
    for t in range(10):
        omd.read_once(float(t * 5), omd.default_reader, 4)
    assert omd.acting() is False, "our own limit is not the owner's need"


def test_the_computer_short_with_no_limit_of_ours_acts_as_before(monkeypatch):
    """(b): the computer has 500 MB free (under half of the 4 GB reserve) and swap is going out with pressure: the act
    comes on the FIRST read, as before (under half acts at once)."""
    _host(monkeypatch, 0.5)
    monkeypatch.setattr(membudget, "available_mb", lambda *a, **k: 500)
    monkeypatch.setattr(membudget, "pressure", lambda kind="memory": {"some_avg10": 12.0})
    counter = {"n": 0}

    def pswpout(path=None):
        counter["n"] += 1
        return counter["n"] * 10
    monkeypatch.setattr(omd, "_pswpout", pswpout)
    omd.read_once(0.0, omd.default_reader, 4)
    assert omd.acting() is True, "under half of the reserve acts on the first read"


def test_a_failed_reading_is_a_line_and_nothing_else(monkeypatch):
    """(c): the computer's memory cannot be read, ten times running: no act, no count, the state as it was."""
    import psutil

    def boom():
        raise OSError("cannot read memory")
    monkeypatch.setattr(psutil, "virtual_memory", boom)
    before = dict(omd._state)
    for t in range(10):
        assert omd.read_once(float(t * 5), omd.default_reader, 4) is None
    assert omd.acting() is False
    assert omd._state["run"] == before["run"] == 0
    assert omd._state["rule"] is None, "no rule is made from a reading that does not exist"


def test_a_failure_during_an_act_keeps_the_act_and_the_return_waits_from_the_first_real_room_reading():
    """auditor-3 10:43:22Z: acting; ten failed reads; then room. The act goes on through the failures; the wait for the return
    starts at the first real read with room (the gap after the failures empties the row), not before them."""
    state = {"fail": False, "avail": 500.0, "pressure": 12.0, "swap": True}

    def reader():
        if state["fail"]:
            raise OSError("cannot read memory")
        return state["avail"], state["pressure"], state["swap"]
    omd.read_once(0.0, reader, 4)                     # under half of the reserve: the act
    assert omd.acting() is True
    state["fail"] = True
    for t in range(5, 55, 5):                          # ten failed reads
        assert omd.read_once(float(t), reader, 4) is None
    assert omd.acting() is True, "a failed reading does not end the act"
    state["fail"], state["avail"], state["pressure"], state["swap"] = False, 40000.0, None, False
    assert omd.read_once(55.0, reader, 4) is None, "the first real room reading starts the wait"
    got = [omd.read_once(float(t), reader, 4) for t in range(60, 660, 5)]   # every 5 s, as the loop reads
    assert got[:-1] == [None] * (len(got) - 1), "not yet: the wait counts from 55 s"
    assert got[-1] == "return" and omd.acting() is False, "back at 655 s: the first wait, from the first room reading"
