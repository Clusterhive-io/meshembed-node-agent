"""OWNER-MEM, the node's rule, pure (developer, 2026-12-26; auditor-3 20:21:06Z points 2, 4, 5; 13:47:40Z point 1). The
rule function only: the caller passes the reads. The reads come every 5 s, as the node reads them; a gap of more than
30 s empties the row and restarts the room."""
import pytest

from meshembed_node.owner_memory import OwnerMemoryRule, DAY_S, reserve_mb, wait_after

pytestmark = pytest.mark.unit
R = 4096.0                      # a reserve of 4 GiB: 3/4 = 3072, 1/2 = 2048


def _feed(rule, start, end, avail, need=0.0, step=5.0):
    """One read every `step` seconds from start to end (inclusive); returns the non-None results."""
    out = []
    t = start
    while t <= end:
        res = rule.observe(t, avail, need_mb=need)
        if res is not None:
            out.append((t, res))
        t += step
    return out


def test_the_line_is_the_larger_of_one_gib_and_the_owner_reserve():
    assert reserve_mb(None) == 1024.0
    assert reserve_mb(0.5) == 1024.0
    assert reserve_mb(4) == 4096.0


def test_one_read_under_half_the_reserve_acts():
    assert OwnerMemoryRule(R).observe(0, 2000) == "act"


def test_three_reads_under_three_quarters_act_and_two_do_not():
    r = OwnerMemoryRule(R)
    assert r.observe(0, 3000) is None
    assert r.observe(5, 3000) is None
    assert r.observe(10, 3000) == "act"


def test_a_read_above_three_quarters_breaks_the_run():
    r = OwnerMemoryRule(R)
    assert r.observe(0, 3000) is None
    assert r.observe(5, 3500) is None
    assert r.observe(10, 3000) is None
    assert r.observe(15, 3000) is None
    assert r.observe(20, 3000) == "act"


def test_a_read_at_or_above_the_reserve_alone_does_not_act():
    r = OwnerMemoryRule(R)
    assert r.observe(0, 5000) is None
    assert r.observe(5, 5000) is None


def test_the_pressure_line_only_where_it_is_read_and_only_three_reads_running():
    off = OwnerMemoryRule(R, pressure_line=False)
    assert all(off.observe(t, 5000, pressure=50.0, swap_out=True) is None for t in (0, 5, 10))
    on = OwnerMemoryRule(R, pressure_line=True)
    assert on.observe(0, 5000, pressure=12.0, swap_out=True) is None
    assert on.observe(5, 5000, pressure=12.0, swap_out=True) is None
    assert on.observe(10, 5000, pressure=12.0, swap_out=True) == "act"


def test_pressure_below_ten_percent_or_no_swap_out_does_not_act():
    on = OwnerMemoryRule(R, pressure_line=True)
    assert all(on.observe(t, 5000, pressure=9.0, swap_out=True) is None for t in (0, 5, 10))
    on2 = OwnerMemoryRule(R, pressure_line=True)
    assert all(on2.observe(t, 5000, pressure=50.0, swap_out=False) is None for t in (0, 5, 10))


def test_the_act_is_written_once_while_it_lasts():
    r = OwnerMemoryRule(R)
    assert r.observe(0, 2000) == "act"
    assert r.observe(5, 2000) is None
    assert r.observe(10, 2000) is None


def test_the_return_needs_the_full_reserve_plus_the_need_held_for_ten_minutes():
    r = OwnerMemoryRule(R)
    assert r.observe(0, 2000) == "act"
    got = _feed(r, 5, 700, 6000, need=1000)
    assert got == [(605, "return")], got                  # room from 5 s; ten minutes later
    assert r.acting is False


def test_room_that_breaks_restarts_the_wait():
    r = OwnerMemoryRule(R)
    assert r.observe(0, 2000) == "act"
    _feed(r, 5, 300, 6000, need=1000)                     # room from 5 s, held 300 s
    assert r.observe(305, 4000, need_mb=1000) is None     # 4000 < 4096 + 1000: the room is gone
    got = _feed(r, 310, 1000, 6000, need=1000)
    assert got == [(910, "return")], got                  # room from 310 s: ten minutes later


def test_the_wait_grows_with_each_end_in_a_day_and_caps_at_sixty_minutes():
    assert [wait_after(n) for n in (1, 2, 3, 4, 9)] == [600.0, 1200.0, 2400.0, 3600.0, 3600.0]


def test_the_second_act_in_a_day_waits_twenty_minutes():
    r = OwnerMemoryRule(R)
    assert r.observe(0, 2000) == "act"
    assert _feed(r, 5, 700, 6000)[-1][1] == "return"       # return 1 at 605 s
    assert r.observe(1000, 2000) == "act"                 # act 2 within the day
    assert _feed(r, 1005, 1000 + 600 + 60, 6000) == []     # 10 minutes are not enough now
    assert _feed(r, 1000 + 660, 1000 + 1300, 6000)[-1][1] == "return"


def test_an_end_older_than_a_day_does_not_count():
    r = OwnerMemoryRule(R)
    assert r.observe(0, 2000) == "act"
    assert _feed(r, 5, 700, 6000)[-1][1] == "return"
    later = DAY_S + 10000
    assert r.observe(later, 2000) == "act"
    assert _feed(r, later + 5, later + 700, 6000)[-1][1] == "return"    # ten minutes again


# auditor-3 (12-26 13:47:40Z, point 1): reads that do not follow each other
def test_a_gap_of_more_than_thirty_seconds_empties_the_row():
    r = OwnerMemoryRule(R)
    assert r.observe(0, 3000) is None
    assert r.observe(5, 3000) is None
    assert r.observe(100, 3000) is None                   # 95 s gap: the row is empty again, this is one read
    assert r.observe(105, 3000) is None
    assert r.observe(110, 3000) == "act"                  # three in a row again


def test_one_read_under_half_still_acts_at_once_after_a_gap():
    r = OwnerMemoryRule(R)
    assert r.observe(0, 3000) is None
    assert r.observe(500, 2000) == "act"


def test_a_gap_within_the_wait_starts_the_wait_again():
    r = OwnerMemoryRule(R)
    assert r.observe(0, 2000) == "act"
    _feed(r, 5, 300, 6000, need=0)                        # room from 5 s, 300 s held
    assert r.observe(400, 6000) is None                   # 100 s gap: the room starts again at 400
    got = _feed(r, 405, 1100, 6000)
    assert got == [(1000.0, "return")], got               # ten minutes from the read at 400 s, not from 5 s
