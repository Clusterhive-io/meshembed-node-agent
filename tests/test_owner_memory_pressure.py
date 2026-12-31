"""OWNER-MEM, the act by pressure (developer, 2026-12-26; auditor-3 18:32:04Z; mended 2026-12-30, auditor-3 14:30:23Z):
memory pressure of 10 % or more with swap going out, in three reads, is an act only while the free figure is under TWICE
the reserve (1,024 MiB here, so 2,048 MiB); the same three again after it are level 2; pressure gone keeps the chat; the
return asks the pressure too, under twice the reserve; a machine without a pressure figure never comes this way."""
import pytest

from meshembed_node import owner_memory_duty as omd

pytestmark = pytest.mark.unit

UNDER_TWICE = 1900.0      # under twice the 1,024 MiB line: the pressure counts
OVER_TWICE = 3000.0       # over twice the line: the pressure does not count, whatever the swapping


@pytest.fixture(autouse=True)
def _reset():
    def clear():
        with omd._lock:
            omd._state.update({"acting": False, "rule": None, "rule_reserve": None, "last_pswpout": None, "run": 0})
        omd._level2["on"] = False
        omd._bound["duty"] = None
        omd._bound["encoder"] = None
    clear()
    yield
    clear()


def _r(t, avail, pressure, swap):
    return omd.read_once(t, lambda: (avail, pressure, swap), None)     # the default line: 1,024 MiB


def test_pressure_with_swapping_acts_only_under_twice_the_reserve():
    # over twice the line: three reads with pressure and swapping make NO act
    for t in (0.0, 5.0, 10.0):
        assert _r(t, OVER_TWICE, 12.0, True) is None
    assert omd.acting() is False
    # under twice the line: the same three reads are an act
    assert _r(15.0, UNDER_TWICE, 12.0, True) is None
    assert _r(20.0, UNDER_TWICE, 12.0, True) is None
    assert _r(25.0, UNDER_TWICE, 12.0, True) == "act"
    assert omd.acting() is True and omd.gated() is False       # level 1 only


def test_the_same_three_again_after_the_act_are_level_two():
    for t in (0.0, 5.0, 10.0):
        _r(t, UNDER_TWICE, 12.0, True)
    for t in (15.0, 20.0, 25.0):
        _r(t, UNDER_TWICE, 12.0, True)
    assert omd.gated() is True


def test_pressure_gone_keeps_the_chat_even_when_the_free_figure_was_low_before():
    for t in (0.0, 5.0, 10.0):
        _r(t, UNDER_TWICE, 12.0, True)                         # act
    _r(15.0, UNDER_TWICE, 0.0, False)                          # pressure gone
    _r(20.0, UNDER_TWICE, 0.0, False)
    _r(25.0, UNDER_TWICE, 0.0, False)
    assert omd.gated() is False, "pressure gone and the free figure fine: the chat stays"


def test_the_return_asks_the_pressure_too_under_twice_the_reserve():
    for t in (0.0, 5.0, 10.0):
        _r(t, UNDER_TWICE, 12.0, True)                         # act
    got = []
    t = 15.0
    while t <= 2 * 3600:                                       # under twice the line, pressure and swapping still on
        r = _r(t, UNDER_TWICE, 12.0, True)
        if r is not None:
            got.append((t, r))
        t += 5.0
    assert got == [], "the model came back while pressure and swapping went on under twice the reserve"
    # over twice the line, the pressure still going on: the model may come back (the guard is under twice only)
    t2 = t
    while t2 <= t + 3600:
        r = _r(t2, 9000.0, 12.0, True)
        if r is not None:
            got.append((t2, r))
        t2 += 5.0
    assert got and got[0][1] == "return", got


def test_a_machine_without_a_pressure_figure_never_acts_on_pressure():
    for t in (0.0, 5.0, 10.0):
        assert _r(t, UNDER_TWICE, None, True) is None, "no pressure figure: no act on it (a Mac, a Windows machine)"
    assert omd.acting() is False
