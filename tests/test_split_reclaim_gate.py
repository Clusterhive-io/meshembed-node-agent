"""SPLIT-RECLAIM-UNREACHED (auditor-3 22:49:43Z point 1; busy rule 23:02:37Z point 2; developer 2026-12-26): while a gate is
on, the worker loop turns round before the line that releases a split share for the owner (reclaim_for_owner, after the
poll). The primary worker releases the share in the gated round itself, before it sleeps. "busy" comes from one sample, so
it releases only from the third gated round in a row; every other word releases at once. Drives the REAL _worker_loop."""
import pytest

from meshembed_node import pause, split_handoff, worker

pytestmark = pytest.mark.unit


class _Stop(BaseException):
    pass


class _Cfg:
    poll_min_s = 0.0
    poll_max_s = 0.0
    backend_url = "http://backend.invalid"
    api_key = "k"
    node_id = "n"

    def __getattr__(self, name):
        return None


class _Enc:
    def installed_models(self):
        return []

    def set_served_models(self, ids):
        pass


@pytest.fixture
def gated_loop(monkeypatch):
    """reasons[k] is the gate's word in round k (round = the sleeps before it); past the list the gate is free."""
    events = []
    state = {"sleeps": 0}
    monkeypatch.setattr(worker, "_GATE_BUSY_ROUNDS", 0)
    monkeypatch.setattr(worker, "_HB_LIMITS", worker._UNSET)
    monkeypatch.setattr(pause, "enforce", lambda *a, **k: None)
    monkeypatch.setattr(worker, "_llm_installed", lambda cfg: [])
    monkeypatch.setattr(worker, "_adopt_mirror", lambda *a, **k: False)
    monkeypatch.setattr(worker, "_sync_io_limits", lambda limits: None)
    # as the real function: a falsy reason ("the owner does not need the machine") is a no-op
    monkeypatch.setattr(split_handoff, "reclaim_for_owner",
                        lambda reason, **kw: (events.append(("reclaim", reason)) if reason else None) and None)

    class _T:
        def __init__(self, *a, **k):
            pass

        def start(self):
            pass
    monkeypatch.setattr(worker.threading, "Thread", _T)
    monkeypatch.setenv("MESHEMBED_QUOTE_EVERY_N_POLLS", "1000")
    monkeypatch.setenv("MESHEMBED_PROBE_EVERY_N_POLLS", "1000")

    def run(reasons, max_sleeps=None):
        reasons = list(reasons)
        n_rounds = max_sleeps if max_sleeps is not None else len(reasons)

        def gate(limits):
            k = state["sleeps"]
            return reasons[k] if k < len(reasons) else None
        monkeypatch.setattr(worker, "_gate_reason", gate)

        def fake_poll(cfg, **kw):
            events.append(("poll",))
            return {}

        def fake_post(base, path, payload, api_key, timeout=60):
            return {"ok": True, "resource_limits": {"only_when_idle": True, "max_ram_gb": 1.0}}

        def fake_sleep(s):
            state["sleeps"] += 1
            events.append(("sleep",))
            if state["sleeps"] >= n_rounds:
                raise _Stop()
            return False
        monkeypatch.setattr(worker, "_poll", fake_poll)
        monkeypatch.setattr(worker, "_post", fake_post)
        monkeypatch.setattr(worker, "_sleep_or_drain", fake_sleep)
        with pytest.raises(_Stop):
            worker._worker_loop(_Cfg(), _Enc(), 0, True)
        return events
    return run


def _reclaims(events):
    return [e for e in events if e[0] == "reclaim"]


def test_a_gated_round_releases_the_split_share_before_it_sleeps(gated_loop):
    events = gated_loop(["owner_memory"])
    assert ("poll",) not in events, "the gate stops the pull (today's behaviour)"
    first_sleep = events.index(("sleep",))
    assert ("reclaim", "owner_memory") in events[:first_sleep], "the share is released in the gated round itself"


def test_one_release_per_gated_round_and_the_gate_word_is_passed(gated_loop):
    events = gated_loop(["owner_memory"])
    assert _reclaims(events) == [("reclaim", "owner_memory")]


def test_busy_twice_then_free_then_busy_releases_nothing(gated_loop):
    """auditor-3 23:02:37Z: busy, busy, free, busy = nothing released (the run of busy rounds is broken by a free one)."""
    events = gated_loop(["busy", "busy", None, "busy"])
    assert _reclaims(events) == []


def test_three_busy_rounds_in_a_row_release_the_share_once_the_third_comes(gated_loop):
    events = gated_loop(["busy", "busy", "busy"])
    assert _reclaims(events) == [("reclaim", "busy")], "released from the third busy round, not before"


def test_a_busy_run_of_two_releases_nothing(gated_loop):
    events = gated_loop(["busy", "busy"])
    assert _reclaims(events) == []


def test_busy_twice_then_memory_releases_at_once(gated_loop):
    """Every word other than busy releases in the first round it is read."""
    events = gated_loop(["busy", "busy", "owner_memory"])
    assert _reclaims(events) == [("reclaim", "owner_memory")]


@pytest.fixture
def call_loop(monkeypatch):
    """The gate answers per CALL (the pre-poll read and the post-poll read are two calls). After the list it is free."""
    events = []
    state = {"sleeps": 0, "calls": 0}
    monkeypatch.setattr(worker, "_GATE_BUSY_ROUNDS", 0)
    monkeypatch.setattr(worker, "_HB_LIMITS", worker._UNSET)
    monkeypatch.setattr(pause, "enforce", lambda *a, **k: None)
    monkeypatch.setattr(worker, "_llm_installed", lambda cfg: [])
    monkeypatch.setattr(worker, "_adopt_mirror", lambda *a, **k: False)
    monkeypatch.setattr(worker, "_sync_io_limits", lambda limits: None)
    monkeypatch.setattr(split_handoff, "reclaim_for_owner",
                        lambda reason, **kw: (events.append(("reclaim", reason)) if reason else None) and None)

    class _T:
        def __init__(self, *a, **k):
            pass

        def start(self):
            pass
    monkeypatch.setattr(worker.threading, "Thread", _T)
    monkeypatch.setenv("MESHEMBED_QUOTE_EVERY_N_POLLS", "1000")
    monkeypatch.setenv("MESHEMBED_PROBE_EVERY_N_POLLS", "1000")

    def run(calls, primary=True, rounds=1):
        calls = list(calls)

        def gate(limits):
            k = state["calls"]
            state["calls"] += 1
            return calls[k] if k < len(calls) else None
        monkeypatch.setattr(worker, "_gate_reason", gate)

        def fake_poll(cfg, **kw):
            events.append(("poll",))
            return {}

        def fake_post(base, path, payload, api_key, timeout=60):
            return {"ok": True, "resource_limits": {"only_when_idle": True, "max_ram_gb": 1.0}}

        def fake_sleep(s):
            state["sleeps"] += 1
            events.append(("sleep",))
            if state["sleeps"] >= rounds:
                raise _Stop()
            return False
        monkeypatch.setattr(worker, "_poll", fake_poll)
        monkeypatch.setattr(worker, "_post", fake_post)
        monkeypatch.setattr(worker, "_sleep_or_drain", fake_sleep)
        with pytest.raises(_Stop):
            worker._worker_loop(_Cfg(), _Enc(), 0, primary)
        return events
    return run


def test_a_busy_second_read_after_a_free_first_read_releases_nothing(call_loop):
    """auditor-3 02:07:18Z, point 2: the post-poll read is a second sample; "busy" there releases nothing."""
    events = call_loop([None, "busy"])
    assert _reclaims(events) == []


def test_a_paused_second_read_after_a_free_first_read_releases_at_once(call_loop):
    events = call_loop([None, "paused"])
    assert _reclaims(events) == [("reclaim", "paused")]


def test_a_non_primary_free_read_does_not_reset_the_primary_busy_count(call_loop):
    """auditor-3 02:07:18Z, point 3: the busy count belongs to the primary; another worker loop's free read leaves it."""
    worker._GATE_BUSY_ROUNDS = 2
    call_loop([None], primary=False)
    assert worker._GATE_BUSY_ROUNDS == 2, "a non-primary loop does not reset the primary's run of busy rounds"
