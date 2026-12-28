"""OWNER-MEM, our own load and the circle (developer, 2026-12-26; auditor-3 18:35:58Z, points 2 and 3): while a load of ours
runs, its growth is not the owner's need (the count for level 2 waits until the load ends or five minutes pass; one read under
half still counts at once); and a chat that leaves by owner_memory and comes back waits longer each time (10, 20, 40, 60)."""
import pytest

from meshembed_node import encoder as enc
from meshembed_node import owner_memory_duty as omd

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _reset():
    def clear():
        with omd._lock:
            omd._state.update({"acting": False, "rule": None, "rule_reserve": None, "last_pswpout": None, "run": 0,
                               "plan_counted": None, "plan_done": set()})
        from meshembed_node import own_load as _ol
        with _ol._OWN_LOAD_LOCK:
            _ol._HOLDS.clear()
        omd._level2["on"] = False
        omd._bound["duty"] = None
        omd._bound["encoder"] = None
        with enc._OWN_LOAD_LOCK:
            enc._OWN_LOAD.update({"n": 0, "since": None})
    clear()
    yield
    clear()


def _r(t, avail, pressure=None, swap=False):
    return omd.read_once(t, lambda: (avail, pressure, swap), None)


def test_a_load_of_ours_does_not_gate_the_chat_for_its_first_five_minutes():
    enc.own_load_begin(now=0.0)                        # our load starts; pressure and swapping rise by us alone
    for t in (0.0, 5.0, 10.0):
        _r(t, 700.0, 12.0, True)                       # the act (pressure, three reads)
    assert omd.acting() is True
    for t in (15.0, 20.0, 25.0, 30.0, 35.0, 40.0, 45.0, 50.0, 55.0, 60.0):
        _r(t, 700.0, 12.0, True)                       # a minute under three quarters, during our load
    assert omd.gated() is False, "our own load must not gate the chat"
    enc.own_load_end()                                 # the load ends
    for t in (65.0, 70.0, 75.0):
        _r(t, 700.0, 12.0, True)
    assert omd.gated() is True, "after the load ends, the count begins and three reads gate"


def test_a_load_that_runs_five_minutes_stops_holding_the_count():
    enc.own_load_begin(now=0.0)
    for t in (0.0, 5.0, 10.0):
        _r(t, 700.0)                                   # the act
    t = 15.0
    while t <= 295.0:                                  # under five minutes, the load still running
        _r(t, 700.0)
        t += 5.0
    assert omd.gated() is False
    _r(300.0, 700.0)                                   # five minutes: the count begins even though the load still runs
    _r(305.0, 700.0)
    _r(310.0, 700.0)
    assert omd.gated() is True, "after five minutes the count begins even though the load still runs"


def test_one_read_under_half_gates_at_once_even_during_our_load():
    enc.own_load_begin(now=0.0)
    for t in (0.0, 5.0, 10.0):
        _r(t, 700.0)
    _r(15.0, 400.0)                                    # under half of 1,024 (512)
    assert omd.gated() is True


def test_the_wait_grows_through_the_duty_and_the_second_return_waits_twenty_minutes():
    """auditor-3 point 3: a chat that leaves by owner_memory and comes back waits 10, then 20 minutes, through the loop."""
    def cycle(t0, reads_low, room_s, reads_room):
        for k in range(reads_low):
            _r(t0 + 5.0 * k, 700.0)                    # the act (the first three) and more under the line
        t = t0 + 5.0 * reads_low
        ret = None
        while t <= t0 + 5.0 * reads_low + room_s + 60:
            res = _r(t, 2000.0)
            if res == "return":
                ret = t
                break
            t += 5.0
        return ret, t0 + 5.0 * reads_low

    ret1, start1 = cycle(0.0, 3, 700, 0)
    assert ret1 is not None and (ret1 - start1) == pytest.approx(600.0, abs=5.0), (ret1, start1)
    start2 = ret1 + 1000.0                             # a second act within the day
    ret2, s2 = cycle(start2, 3, 1500, 0)
    assert ret2 is not None and (ret2 - s2) == pytest.approx(1200.0, abs=5.0), (ret2, s2)


class _FakePlanDuty:
    """The serve duty as the owner's duty sees it: loading() is True while a plan is taken and not yet answering."""
    def __init__(self):
        self.busy = True

    def loading_plan(self):
        return "p-fake" if self.busy else None


def test_reads_before_our_load_do_not_count_after_it():
    """auditor-3 20:32:08Z, point 3: the count from before a load is set to zero while it runs, so two reads before and one
    after make one, not three."""
    _r(0.0, 700.0, 12.0, True)
    _r(5.0, 700.0, 12.0, True)
    _r(10.0, 700.0, 12.0, True)                      # the act
    _r(15.0, 700.0, 12.0, True)
    _r(20.0, 700.0, 12.0, True)                      # two reads under, counted
    enc.own_load_begin(now=25.0)
    _r(25.0, 700.0, 12.0, True)                      # our load starts: the count goes to zero
    enc.own_load_end()
    _r(30.0, 700.0, 12.0, True)
    _r(35.0, 700.0, 12.0, True)
    assert omd.gated() is False, "two reads before the load and one after must not make three"
    _r(40.0, 700.0, 12.0, True)                      # third read after the load: now the gate
    assert omd.gated() is True


def test_a_plan_taken_and_not_answering_holds_the_count_as_a_load_does():
    """auditor-3 20:32:08Z, point 2: a serve plan taken and not yet ready is our load. A minute of pressure while it is
    loading keeps the chat; once it is ready, the count runs again."""
    duty = _FakePlanDuty()
    omd.bind_duty(duty)
    _r(0.0, 700.0, 12.0, True)
    _r(5.0, 700.0, 12.0, True)
    _r(10.0, 700.0, 12.0, True)                      # the act
    t = 15.0
    while t <= 75.0:
        _r(t, 700.0, 12.0, True)                     # a minute of pressure while the plan loads
        t += 5.0
    assert omd.gated() is False, "a plan that is loading is our load: the chat stays"
    duty.busy = False                                # the plan answers: ready
    for t in (80.0, 85.0):
        _r(t, 700.0, 12.0, True)
    assert omd.gated() is False
    _r(90.0, 700.0, 12.0, True)
    assert omd.gated() is True, "once ready, three reads under gate the chat again"


def test_a_plan_that_never_answers_is_held_for_five_minutes_only():
    duty = _FakePlanDuty()
    omd.bind_duty(duty)
    _r(0.0, 700.0, 12.0, True)
    _r(5.0, 700.0, 12.0, True)
    _r(10.0, 700.0, 12.0, True)                      # the act
    t = 15.0
    while t <= 295.0:                                # the hold began at the first read (t = 0): five minutes to 300
        _r(t, 700.0, 12.0, True)
        t += 5.0
    assert omd.gated() is False
    _r(300.0, 700.0, 12.0, True)                     # the cap: the hold is over, the count runs
    _r(305.0, 700.0, 12.0, True)
    assert omd.gated() is False, "two reads after the cap are not three"
    _r(310.0, 700.0, 12.0, True)
    assert omd.gated() is True, "the hold is capped at five minutes whatever the plan says"


def test_the_real_serve_duty_plan_not_answering_holds_the_count(tmp_path):
    """auditor-3 20:32:08Z, point 2, on the real duty: a plan taken whose launcher does not answer is our load; a minute of
    pressure keeps the chat; once the launcher answers, the count runs again."""
    from meshembed_node import serve_duty as SDY
    state = {"running": None}
    d = SDY.ServeDuty("node-a", lambda *a: (204, None), gate=lambda: None, paused=lambda: False,
                      stage=lambda sha: True, model_id_for=lambda sha: "meshembed/chat-model",
                      request=tmp_path / "req", clock=lambda: 0.0, health=lambda: True, trusted=None,
                      serve_once=lambda *a, **k: "served", running_plan=lambda: state["running"])
    d._active = {"plan": {"plan_id": "p-chat", "expires_at": 10 ** 10, "model_sha": "sha-chat"},
                 "model_id": "meshembed/chat-model", "model_sha": "sha-chat"}
    omd.bind_duty(d)
    assert d.loading() is True
    _r(0.0, 700.0, 12.0, True)
    _r(5.0, 700.0, 12.0, True)
    _r(10.0, 700.0, 12.0, True)                      # the act
    t = 15.0
    while t <= 75.0:
        _r(t, 700.0, 12.0, True)                     # a minute of pressure while the launcher has not answered
        t += 5.0
    assert omd.gated() is False, "a plan taken and not answering is our load: the chat stays"
    state["running"] = "p-chat"                      # the launcher answers: ready
    assert d.loading() is False
    for t in (80.0, 85.0):
        _r(t, 700.0, 12.0, True)
    assert omd.gated() is False
    _r(90.0, 700.0, 12.0, True)
    assert omd.gated() is True, "once ready, three reads under gate the chat again"


def _real_duty(tmp_path, state):
    from meshembed_node import serve_duty as SDY
    d = SDY.ServeDuty("node-a", lambda *a: (204, None), gate=lambda: None, paused=lambda: False,
                      stage=lambda sha: True, model_id_for=lambda sha: "meshembed/chat-model",
                      request=tmp_path / "req", clock=lambda: 0.0, health=lambda: state["h"], trusted=None,
                      serve_once=lambda *a, **k: "served", running_plan=lambda: state["running"])
    d._active = {"plan": {"plan_id": "p-chat", "expires_at": 10 ** 10, "model_sha": "sha-chat"},
                 "model_id": "meshembed/chat-model", "model_sha": "sha-chat"}
    omd.bind_duty(d)
    return d


def test_a_plan_that_answered_once_is_not_loading_when_its_health_stalls(tmp_path):
    """auditor-3 20:41:51Z (a): ready once, then the health answers every second read, under the owner's pressure:
    the chat is not held; the gate comes at the third read under, as if it answered."""
    state = {"running": "p-chat", "h": True}
    d = _real_duty(tmp_path, state)
    _r(0.0, 2000.0)                                  # the plan answers: ready once (plenty of memory, no act)
    assert d.loading() is False
    for t in (5.0, 10.0, 15.0):
        _r(t, 700.0, 12.0, True)                     # the act (the third pressure read)
    assert omd.acting() is True
    for i, t in enumerate((20.0, 25.0, 30.0)):
        state["h"] = (i % 2 == 0)                    # the health question is not answered every second read
        _r(t, 700.0, 12.0, True)
        if t == 25.0:
            assert omd.gated() is False
    assert omd.gated() is True, "a plan that answered once is not held by a stalled health question"


def test_a_refused_plan_is_not_loading(tmp_path, monkeypatch):
    """auditor-3 20:41:51Z (b): a refused plan is not a load of ours; the chat is not held for it."""
    from meshembed_node import serve_duty as SDY
    monkeypatch.setattr(SDY, "_launch_result", lambda: {"plan_id": "p-chat", "result": "refused:nonce_used", "at": 1})
    state = {"running": None, "h": True}
    d = _real_duty(tmp_path, state)
    assert d.loading() is False
    _r(0.0, 2000.0)
    for t in (5.0, 10.0, 15.0):
        _r(t, 700.0, 12.0, True)
    for t in (20.0, 25.0, 30.0):
        _r(t, 700.0, 12.0, True)
    assert omd.gated() is True, "nothing holds the count for a refused plan: the gate comes at the third read"


def _real_stage(tmp_path, state):
    """A member of a serve split (role stage): its unit runs or not, as the state says."""
    from meshembed_node import serve_duty as SDY
    d = SDY.ServeDuty("node-a", lambda *a: (204, None), gate=lambda: None, paused=lambda: False,
                      stage=lambda sha: True, model_id_for=lambda sha: "meshembed/chat-model",
                      request=tmp_path / "req", clock=lambda: 0.0, health=lambda: True, trusted=None,
                      serve_once=lambda *a, **k: "served", running_plan=lambda: None,
                      split_plan=lambda: {"plan_id": "p-split", "role": "stage", "model_sha": "sha-x",
                                          "expires_at": 10 ** 10},
                      stage_running=lambda pid: state["up"])
    omd.bind_duty(d)
    return d


def test_a_split_member_whose_unit_runs_holds_the_count_for_a_minute_of_pressure(tmp_path):
    """auditor-3 23:02:37Z, point 4: a member's load runs from the first sight of its unit running; a minute of pressure
    in its first five minutes keeps the chat."""
    state = {"up": True}
    _real_stage(tmp_path, state)
    _r(0.0, 2000.0)                                   # the unit is seen running; no act yet
    for t in (5.0, 10.0, 15.0):
        _r(t, 700.0, 12.0, True)                      # the act
    for t in range(20, 81, 5):
        _r(float(t), 700.0, 12.0, True)
    assert omd.gated() is False, "a member's share is loading: the chat stays"


def test_a_split_member_hold_is_capped_at_five_minutes(tmp_path):
    state = {"up": True}
    _real_stage(tmp_path, state)
    _r(0.0, 2000.0)
    for t in (5.0, 10.0, 15.0):
        _r(t, 700.0, 12.0, True)
    for t in range(20, 296, 5):
        _r(float(t), 700.0, 12.0, True)
    assert omd.gated() is False
    _r(300.0, 700.0, 12.0, True)
    _r(305.0, 700.0, 12.0, True)
    assert omd.gated() is False, "the hold has ended at five minutes: two reads are not three"
    _r(310.0, 700.0, 12.0, True)
    assert omd.gated() is True


def test_a_split_member_whose_unit_is_not_running_does_not_hold(tmp_path):
    state = {"up": False}
    _real_stage(tmp_path, state)
    _r(0.0, 2000.0)
    for t in (5.0, 10.0, 15.0):
        _r(t, 700.0, 12.0, True)
    for t in (20.0, 25.0, 30.0):
        _r(t, 700.0, 12.0, True)
    assert omd.gated() is True, "no unit running = no load of ours: the gate comes at the third read"


def _real_stage_gated(tmp_path, state):
    """A split member whose unit runs; the chain's gate is the state's word (None = free)."""
    from meshembed_node import serve_duty as SDY
    d = SDY.ServeDuty("node-a", lambda *a: (204, None), gate=lambda: state["gate"], paused=lambda: False,
                      stage=lambda sha: True, model_id_for=lambda sha: "meshembed/chat-model",
                      request=tmp_path / "req", clock=lambda: 0.0, health=lambda: True, trusted=None,
                      serve_once=lambda *a, **k: "served", running_plan=lambda: None,
                      split_plan=lambda: {"plan_id": "p-split", "role": "stage", "model_sha": "sha-x",
                                          "expires_at": 10 ** 10},
                      stage_running=lambda pid: state["up"])
    omd.bind_duty(d)
    return d


def test_a_member_whose_share_has_run_for_an_hour_does_not_hold_a_later_load(tmp_path):
    """auditor-3 02:07:18Z, point 1 (a): the member's hold is five minutes from its first sight, once; an embedding load that
    begins an hour later is counted on its own five minutes, under pressure."""
    from meshembed_node import own_load
    state = {"up": True, "gate": None}
    _real_stage_gated(tmp_path, state)
    _r(0.0, 2000.0)                                   # the unit is seen running: the hold starts here
    for t in (5.0, 10.0, 15.0):
        _r(t, 700.0, 12.0, True)                      # the act
    for t in range(20, 301, 5):
        _r(float(t), 700.0, 12.0, True)               # the member's five minutes end at 300
    assert own_load.held_since("p-split") is None, "the member's hold ended at its five minutes"
    own_load.begin(now=3600.0)                        # an embedding model begins to load, an hour later
    for t in range(3605, 3651, 5):
        _r(float(t), 700.0, 12.0, True)
    assert omd.gated() is False, "our own load an hour later is not the owner's need"
    own_load.end()
    for t in (3655.0, 3660.0):
        _r(t, 700.0, 12.0, True)
    assert omd.gated() is False
    _r(3665.0, 700.0, 12.0, True)
    assert omd.gated() is True


def test_a_plan_is_held_once_even_when_a_gate_comes_and_goes(tmp_path):
    """auditor-3 02:07:18Z, point 1 (b): a short gate ends the member's hold; when the gate goes, the same plan is not held
    again: no second five minutes for the same plan id."""
    from meshembed_node import own_load
    state = {"up": True, "gate": None}
    _real_stage_gated(tmp_path, state)
    _r(0.0, 2000.0)
    assert own_load.held_since("p-split") == 0.0
    state["gate"] = "owner_memory"                    # a gate on at 100 s: the member is held out
    _r(100.0, 2000.0)
    assert own_load.pending_any(100.0) is False
    state["gate"] = None                              # the gate goes at 110 s: the same plan is loading again
    _r(110.0, 2000.0)
    assert own_load.held_since("p-split") is None, "a plan that was held and ended is not held again"
    assert own_load.pending_any(120.0) is False


def test_a_plan_held_once_is_not_held_again_after_its_five_minutes(tmp_path):
    from meshembed_node import own_load
    state = {"up": True, "gate": None}
    _real_stage_gated(tmp_path, state)
    _r(0.0, 2000.0)
    _r(300.0, 2000.0)
    assert own_load.held_since("p-split") is None
    _r(305.0, 2000.0)
    assert own_load.held_since("p-split") is None
    assert own_load.pending_any(305.0) is False


def test_a_failed_read_of_the_serve_duty_changes_nothing(tmp_path):
    """auditor-3 10:19:36Z: one failed read ends nothing: the plan's hold goes on, and its id is not marked done."""
    state = {"up": True, "gate": None, "fail": False}
    d = _real_stage_gated(tmp_path, state)
    _r(0.0, 2000.0)
    from meshembed_node import own_load
    assert own_load.held_since("p-split") == 0.0
    real = d.loading_plan

    def flaky():
        if state["fail"]:
            raise RuntimeError("read failed")
        return real()
    d.loading_plan = flaky
    state["fail"] = True
    _r(50.0, 2000.0)                                  # the read fails
    assert own_load.held_since("p-split") == 0.0, "a failed read keeps the hold"
    state["fail"] = False
    _r(55.0, 2000.0)
    assert own_load.held_since("p-split") == 0.0, "the hold goes on after the read works again"
    assert "p-split" not in omd._state.get("plan_done", set()), "a failed read does not mark the plan done"
