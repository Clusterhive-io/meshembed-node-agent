"""OS-UPDATE-RESTARTS-AGENT, the agent's side (auditor-3 22:59:38Z; auditor MAIN 21:41:34Z, 5). A pure decision with a clock of
its own: the sign (its own list, or libs.json of the chat server: stale, at younger than two hours, the running pid), the first
sign remembered on disk, the last restart of this kind remembered too; 24 h between restarts of this kind; a restart waits for
a quiet moment unless 24 h have passed since the first sign; never while paused or without systemd above it."""
import pytest

from meshembed_node import os_restart as R

pytestmark = pytest.mark.unit
DAY = 86400.0
NOW = 1_000_000.0
Q = dict(paused=False, systemd=True, platform_ok=True, quiet=True)


def _libs(pid=77, stale=True, at=NOW - 60):
    return {"pid": pid, "stale": stale, "at": at}


def test_no_sign_means_no_action_and_the_first_sign_is_forgotten():
    act, st, _ = R.decide(NOW, local_sign=False, libs=_libs(stale=False), running_pid=77, state={"first_sign": NOW - 5}, **Q)
    assert act == "none" and st["first_sign"] is None


def test_a_sign_in_the_agents_own_list_restarts_when_quiet_after_30_minutes():
    act, st, why = R.decide(NOW, local_sign=True, libs=None, running_pid=None, state={}, **Q)
    assert act == "wait"                                        # the first look does not restart (a system update may run)
    act, st, why = R.decide(NOW + 1800, local_sign=True, libs=None, running_pid=None, state=st, **Q)
    assert act == "restart" and st["last_restart"] == NOW + 1800 and "quiet" in why


def test_the_chat_servers_sign_counts_only_when_fresh_and_the_running_pid():
    old = {"first_sign": NOW - 1800}                            # the sign stood 30 minutes already
    assert R.decide(NOW, local_sign=False, libs=_libs(), running_pid=77, state=old, **Q)[0] == "restart"
    assert R.decide(NOW, local_sign=False, libs=_libs(pid=5), running_pid=77, state=old, **Q)[0] == "none"   # another pid
    assert R.decide(NOW, local_sign=False, libs=_libs(at=NOW - 3 * 3600), running_pid=77, state=old, **Q)[0] == "none"  # old


def test_not_quiet_waits_and_the_first_sign_is_remembered():
    act, st, why = R.decide(NOW, local_sign=True, libs=None, running_pid=None, state={}, **dict(Q, quiet=False))
    assert act == "wait" and st["first_sign"] == NOW


def test_after_24_hours_from_the_first_sign_it_goes_even_if_not_quiet():
    act, st, why = R.decide(NOW + DAY, local_sign=True, libs=None, running_pid=None,
                            state={"first_sign": NOW}, **dict(Q, quiet=False))
    assert act == "restart_after_wait" and "24" in why


def test_the_sign_stays_after_the_restart_and_no_second_restart_comes_within_24_hours():
    # auditor-3's case that must not be missing: restart, the sign still there, one line and nothing more
    act, st, _ = R.decide(NOW, local_sign=True, libs=None, running_pid=None, state={"first_sign": NOW - 1800}, **Q)
    assert act == "restart"
    act2, st2, why2 = R.decide(NOW + 600, local_sign=True, libs=None, running_pid=None, state=st, **Q)
    assert act2 == "none" and "24" in why2
    act3, st3, _ = R.decide(NOW + DAY + 1, local_sign=True, libs=None, running_pid=None, state=st2, **Q)
    assert act3 == "wait"                                       # after a restart the first sign counts anew (30 min)
    act4, _, _ = R.decide(NOW + DAY + 1 + 1800, local_sign=True, libs=None, running_pid=None, state=st3, **Q)
    assert act4 == "restart"


def test_an_unreadable_or_future_time_is_mended_to_now_so_the_24_hours_run(): 
    # auditor-3 23:01:02Z, 1; auditor MAIN 23:01:04Z, 3: the bad value is replaced by now, and the count starts from it
    act, st, _ = R.decide(NOW, local_sign=True, libs=None, running_pid=None,
                          state={"first_sign": "x", "last_restart": NOW + 10}, **dict(Q, quiet=False))
    assert act == "none" and st["last_restart"] == NOW
    act2, _, _ = R.decide(NOW + DAY + 1, local_sign=True, libs=None, running_pid=None, state=st,
                          **dict(Q, quiet=False))
    assert act2 == "wait"                                      # 24 h later: allowed again (the sign must stand 30 min)


def test_an_unreadable_last_restart_is_mended_at_every_look_so_it_does_not_block_for_ever():
    st = {"last_restart": "garbage"}
    act, st, _ = R.decide(NOW, local_sign=True, libs=None, running_pid=None, state=st, **dict(Q, quiet=False))
    assert st["last_restart"] == NOW and act == "none"


@pytest.mark.parametrize("bad", [float("inf"), float("nan"), 0, -5])
def test_only_finite_times_above_zero_are_times(bad):
    act, st, _ = R.decide(NOW, local_sign=True, libs=None, running_pid=None,
                          state={"first_sign": bad, "last_restart": bad}, **dict(Q, quiet=False))
    assert st["first_sign"] is None and st["last_restart"] == NOW and act == "none"   # mended; the 24 h run; sign counts anew


def test_a_sign_must_stand_30_minutes_before_a_restart():
    st = {}
    act, st, _ = R.decide(NOW, local_sign=True, libs=None, running_pid=None, state=st, **Q)
    assert act == "wait"
    act, st, _ = R.decide(NOW + 1799, local_sign=True, libs=None, running_pid=None, state=st, **Q)
    assert act == "wait"
    act, st, _ = R.decide(NOW + 1800, local_sign=True, libs=None, running_pid=None, state=st, **Q)
    assert act == "restart"


@pytest.mark.parametrize("kw,word", [(dict(paused=True), "paused"), (dict(systemd=False), "no_systemd"),
                                     (dict(platform_ok=False), "platform")])
def test_paused_no_systemd_or_another_platform_never_restarts_and_says_which(kw, word):
    act, _, why = R.decide(NOW, local_sign=True, libs=None, running_pid=None, state={}, **dict(Q, **kw))
    assert act == "none" and why == word
