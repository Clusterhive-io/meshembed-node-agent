"""RENEWAL-SECOND-ENDS-CHAT (auditor-3 07:11:08Z, orchestrator 07:09:37Z; the Dell's journal 07:05Z): a renewal in place is
answered by the root launcher about 1.3 s later. Between the duty taking the renewed plan (on_get_job sets the active plan to
the NEW id at once) and the launcher's switch, the launcher still records the OLD plan. The duty then saw "another plan
runs" and ended a 30-hour chat. The rule: while the launcher records exactly the plan we come FROM, and the renewal's own
time limit (RENEW_WAIT_S) is not over, tick() stops nothing and answers "renewing"; status() says unit_not_answering with no
running plan. Any third plan's number stops at once; after the limit, as today. Red on the cut d3e5b3f342e8 by the replay."""
from __future__ import annotations

import json

import pytest

from meshembed_node import serve_duty as SDY

from test_serve_duty import World
from test_serve_renew_inplace import _started
from test_serve_mvp import NOW, _plan  # noqa: F401

pytestmark = pytest.mark.unit


@pytest.fixture
def w(tmp_path):
    return World(tmp_path)


def _renew(d, w):
    w.req.write_text("")
    ren = _plan(plan_id="sv-2", nonce="n-2", draft_sha=None, expires_at=NOW + 6 * 3600)
    d.on_get_job({"serve_plans": [ren]})
    assert w.request()["action"] == "renew"
    w.req.write_text("")
    return ren


def test_0705_replay_the_launcher_still_on_the_old_plan_stops_nothing(w):
    d = _started(w)                                    # sv-1 runs
    _renew(d, w)                                       # the duty takes sv-2; the launcher has not switched yet
    assert d.tick() == "renewing", "the hand-over is not a foreign plan"
    assert w.request() is None, "no stop may be written in the hand-over"


def test_0705_replay_status_during_the_hand_over_is_not_a_mismatch(w):
    d = _started(w)
    _renew(d, w)
    out = d.status()
    assert out["reason"] == "unit_not_answering" and out["running_plan_id"] is None, out


def test_after_the_launcher_takes_the_renewal_the_chat_serves_on(w):
    d = _started(w)
    _renew(d, w)
    w.running = "sv-2"                                  # the launcher switched
    w.health = True                                     # the chat answers
    assert d.tick() == "served"
    assert w.request() is None


def test_the_fallback_start_begins_its_own_limit_and_stops_nothing(w):
    d = _started(w)
    _renew(d, w)
    w.t += SDY.RENEW_WAIT_S                             # the launcher never took it: a normal START of sv-2 (the poll is due)
    d.on_get_job({"serve_plans": [_plan(plan_id="sv-2", nonce="n-2", draft_sha=None,
                                         expires_at=NOW + 6 * 3600)]})
    assert w.request()["action"] == "start"
    w.req.write_text("")
    assert d.tick() == "renewing", "the start has not reached the launcher's record yet: no stop over the start"
    assert w.request() is None


def test_a_third_plan_number_during_the_hand_over_stops_at_once(w):
    d = _started(w)
    _renew(d, w)
    w.running = "sv-3"
    assert d.tick() == "stopped:unit_plan_mismatch"
    assert w.request()["action"] == "stop"


def test_after_the_limit_the_old_mismatch_stop_is_as_today(w):
    d = _started(w)
    _renew(d, w)
    w.t += SDY.RENEW_WAIT_S + SDY.HANDOVER_POLL_S
    assert d.tick() == "stopped:unit_plan_mismatch"
    assert w.request()["action"] == "stop"


def test_the_duty_loop_sleeps_on_renewing(w):
    d = _started(w)
    _renew(d, w)
    seen = []

    class Once:
        n = 0

        def is_set(self):
            self.n += 1
            return self.n > 1

        def wait(self, s):
            seen.append(s)

    d.tick = lambda: "renewing"
    d.stop = lambda: None
    d.run(Once())
    assert seen == [SDY.RENEW_SLEEP_S], "a renewing answer sleeps, or the loop spins at full speed"


def test_case1_a_refused_renewal_fallback_start_comes_before_any_stop(w):
    """Auditor MAIN 07:15:12Z, case 1: the launcher refuses the renewal. The duty ticks every 5 s and polls every 20 s:
    no stop is written, and exactly one START of the renewed plan comes in the 90-110 s window."""
    d = _started(w)
    r = _renew(d, w)
    starts, stops = [], []
    for s in range(0, 140, 5):
        w.t += 5
        d.tick()
        if (s + 5) % 20 == 0:
            d.on_get_job({"serve_plans": [r]})
        q = w.request()
        if q:
            (starts if q["action"] == "start" else stops).append(s + 5)
            w.req.write_text("")
    assert stops == [], "no stop in the hand-over"
    assert len(starts) == 1 and 90 <= starts[0] <= 110, starts


def test_case2_a_stop_then_a_new_plan_starts_it_once(w):
    """Auditor MAIN 07:15:12Z, case 2: a stop during the hand-over (a third plan runs), then a new plan: one START."""
    d = _started(w)
    _renew(d, w)
    w.running = "sv-9"
    assert d.tick() == "stopped:unit_plan_mismatch"
    w.running = None
    w.req.write_text("")
    w.t += 200
    n = _plan(plan_id="sv-3", nonce="n-3", draft_sha=None, expires_at=NOW + 6 * 3600)
    d.on_get_job({"serve_plans": [n]})
    first = w.request()
    w.req.write_text("")
    w.t += 5
    d.on_get_job({"serve_plans": [n]})
    assert first["action"] == "start" and w.request() is None, "the second poll starts nothing"


def test_case3_a_start_that_loads_for_minutes_is_started_once(w):
    """Auditor MAIN 07:15:12Z, case 3: after the fall-back START the model loads for six minutes: ONE START only."""
    d = _started(w)
    r = _renew(d, w)
    starts = 0
    w.t += SDY.RENEW_WAIT_S
    d.on_get_job({"serve_plans": [r]})
    q = w.request()
    starts += q["action"] == "start"
    w.req.write_text("")
    w.running = None
    for _ in range(12):
        w.t += 30
        d.on_get_job({"serve_plans": [r]})
        q = w.request()
        if q:
            starts += q["action"] == "start"
            w.req.write_text("")
    assert starts == 1, starts


class _NoRenewInPlace:
    """The Windows way (auditor-3 07:15:21Z): the system cannot renew in place, so every renewal is a START. A loading plan
    is one of these starts; the duty must send exactly one for it in six minutes of loading."""
    def __init__(self):
        self.starts, self.stops = [], []

    def renew(self, env):
        return False

    def start(self, env):
        self.starts.append(env["plan"]["plan_id"])

    def stop(self, reason):
        self.stops.append(reason)

    def running(self):
        return None

    def health(self):
        return False

    def last_result(self):
        return None

    def connect(self, timeout):
        raise AssertionError("a test serve_once does not open a connection")


def test_the_windows_way_six_minutes_of_loading_is_one_start_of_the_renewed_plan(w):
    fake = _NoRenewInPlace()
    d = w.duty(platform=fake)
    env = _plan(draft_sha=None)
    d.on_get_job({"pinned_models": ["meshembed/qwen3-4b-q8"], "serve_plans": [env]})
    w.running = "sv-1"
    fake.starts.clear()
    r = _plan(plan_id="sv-2", nonce="n-2", draft_sha=None, expires_at=NOW + 6 * 3600)
    d.on_get_job({"pinned_models": ["meshembed/qwen3-4b-q8"], "serve_plans": [r]})
    assert fake.starts == ["sv-2"], "the renewal is a START of the renewed plan, at once"
    w.running = None                                     # the launcher is still loading
    for _ in range(12):
        w.t += 30
        d.on_get_job({"pinned_models": ["meshembed/qwen3-4b-q8"], "serve_plans": [r]})
        d.tick()
    assert fake.starts == ["sv-2"], "one START of the renewed plan in six minutes of loading (got %r)" % (fake.starts,)
    assert fake.stops == [] or all("unit_plan_mismatch" not in s for s in fake.stops), fake.stops


def test_case_d_the_launcher_switches_between_the_first_read_and_the_stop_stops_nothing(w):
    """Auditor-3 07:16:39Z (D): tick() reads a foreign plan, and the launcher has switched to OUR plan before the re-read
    inside the lock: no stop, and the answer is renewing."""
    d = _started(w)
    _renew(d, w)
    reads = iter(["sv-9", "sv-2"])
    d.running_plan = lambda: next(reads, "sv-2")
    assert d.tick() == "renewing", "a switch between the two reads is not a foreign plan"
    assert w.request() is None, "no stop may be written"
