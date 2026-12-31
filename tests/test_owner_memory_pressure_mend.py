"""OWNER-MEM mend for 0.3.96 (auditor-3 14:17:12Z): the pressure way counts only with the free memory under TWICE the
reserve, at the act and at the return; no model download starts while an act lasts.

The case of the trial's computer: 7,544 MB free, a reserve of 1,024 MB, pressure 10.65 %, pages going out: no act.
The same with 1,900 MB free: act (under twice the reserve)."""
import pytest

from meshembed_node import llm
from meshembed_node import owner_memory_duty as omd
from meshembed_node import worker
from meshembed_node.owner_memory import OwnerMemoryRule

pytestmark = pytest.mark.unit

RESERVE = 1024.0


@pytest.fixture(autouse=True)
def _fresh_duty():
    def clear():
        with omd._lock:
            omd._state.update({"acting": False, "rule": None, "rule_reserve": None, "last_pswpout": None,
                               "last_t": None, "run": 0})
        omd._level2["on"] = False
    clear()
    yield
    clear()


def _steady(free_mb, pressure=12.0, swap=True):
    return lambda: (free_mb, pressure, swap)


def test_level_two_does_not_gate_with_pressure_and_plenty_free():
    # the trial's case in the duty itself: an act at 1,900 MB, then 7,544 MB free with the pressure of other programs on
    for t in (0.0, 1.0, 2.0):
        result = omd.read_once(t, _steady(1900.0), 1)
    assert result == "act" and omd.acting() is True
    for t in range(3, 13):
        omd.read_once(float(t), _steady(7544.0), 1)
    assert worker._gate_reason(None) != "owner_memory", "the chat must not leave for nothing"


def test_level_two_gates_with_pressure_under_twice_the_reserve():
    for t in (0.0, 1.0, 2.0):
        omd.read_once(t, _steady(1900.0), 1)
    assert omd.acting() is True
    for t in range(3, 13):
        omd.read_once(float(t), _steady(1900.0), 1)
    assert worker._gate_reason(None) == "owner_memory", "under twice the reserve, the chat leaves by the gate"


def _three_reads(rule, free_mb, pressure=10.65, swap=True, start=0.0):
    out = None
    for i in range(3):
        out = rule.observe(start + i, free_mb, pressure=pressure, swap_out=swap)
    return out


def test_trials_case_with_plenty_free_does_not_act():
    rule = OwnerMemoryRule(reserve_mb=RESERVE, pressure_line=True)
    assert _three_reads(rule, 7544.0) is None
    assert rule.acting is False


def test_same_pressure_under_twice_the_reserve_acts():
    rule = OwnerMemoryRule(reserve_mb=RESERVE, pressure_line=True)
    assert _three_reads(rule, 1900.0) == "act"
    assert rule.acting is True


def test_the_pressure_way_is_off_where_no_pressure_is_read():
    rule = OwnerMemoryRule(reserve_mb=RESERVE, pressure_line=False)
    assert _three_reads(rule, 1900.0) is None


def test_the_first_two_ways_are_unchanged():
    # three reads under three quarters of the reserve still act, whatever the pressure
    rule = OwnerMemoryRule(reserve_mb=RESERVE, pressure_line=True)
    assert _three_reads(rule, 0.7 * RESERVE, pressure=0.0, swap=False) == "act"
    # one read under half of the reserve still acts
    rule2 = OwnerMemoryRule(reserve_mb=RESERVE, pressure_line=True)
    assert rule2.observe(0.0, 0.4 * RESERVE) == "act"


def test_with_more_than_twice_the_reserve_free_pressure_does_not_keep_the_model_away():
    rule = OwnerMemoryRule(reserve_mb=RESERVE, pressure_line=True)
    assert _three_reads(rule, 1900.0) == "act"
    # the owner's memory settles to 7,544 MB free, pressure and swapping still going: the return may come
    t = 3.0
    result = None
    while t < 3.0 + 700.0 and result is None:
        result = rule.observe(t, 7544.0, pressure=10.65, swap_out=True)
        t += 20.0
    assert result == "return"


def test_under_twice_the_reserve_pressure_keeps_the_model_away():
    rule = OwnerMemoryRule(reserve_mb=RESERVE, pressure_line=True)
    assert _three_reads(rule, 1900.0) == "act"
    t = 3.0
    result = None
    while t < 3.0 + 700.0 and result is None:
        result = rule.observe(t, 1900.0, pressure=10.65, swap_out=True)   # over the reserve, under twice of it
        t += 20.0
    assert result is None


def test_a_download_asked_during_an_act_waits(monkeypatch):
    monkeypatch.setattr(omd, "acting", lambda: True)
    assert llm.fetch_gate() == "owner_memory"


def test_a_download_is_not_blocked_by_the_act_when_none_runs(monkeypatch):
    monkeypatch.setattr(omd, "acting", lambda: False)
    assert llm.fetch_gate() != "owner_memory"
