"""0.3.94 idle backoff (DESIGN_IDLE_BACKOFF_0394 Rev 1): a load within 1,800 s after an idle release doubles the wait up to
3,600 s; a later load resets it to the first wait; a first wait above the cap wins. Lightweight: no model is loaded."""
import random
import threading
import time
from collections import OrderedDict

import pytest

from meshembed_node import encoder as E

pytestmark = pytest.mark.unit


class _Stub:
    """A stand-in model: weak-referenceable, as the release path needs."""


def _fresh(monkeypatch, base="300"):
    monkeypatch.setenv("MESHEMBED_EMBED_IDLE_TTL_S", base)
    enc = E.Encoder.__new__(E.Encoder)               # a bare encoder: the wait state only
    enc._idle_wait_s = None
    enc._last_idle_release = None
    return enc


def _release_then_load(enc, t_release, t_load):
    enc._last_idle_release = t_release               # what release_idle sets for an idle release
    enc._backoff_note_load(t_load)
    return enc._idle_wait()


def test_quick_returns_double_the_wait_to_the_cap(monkeypatch):
    enc = _fresh(monkeypatch)
    waits = [enc._idle_wait()]
    t = 0.0
    for _ in range(5):
        waits.append(_release_then_load(enc, t, t + 60.0))   # loaded 60 s after the release: quick
        t += 10000.0
    assert waits == [300.0, 600.0, 1200.0, 2400.0, 3600.0, 3600.0]


def test_a_load_later_than_the_quick_window_resets_the_wait(monkeypatch):
    enc = _fresh(monkeypatch)
    _release_then_load(enc, 0.0, 60.0)
    _release_then_load(enc, 1000.0, 1000.0 + 60.0)
    assert enc._idle_wait() == 1200.0
    assert _release_then_load(enc, 5000.0, 5000.0 + 1801.0) == 300.0


def test_the_quick_window_is_1800_seconds_inclusive(monkeypatch):
    enc = _fresh(monkeypatch)
    assert _release_then_load(enc, 0.0, E.IDLE_QUICK_S) == 600.0        # exactly the window: quick
    enc = _fresh(monkeypatch)
    assert _release_then_load(enc, 0.0, E.IDLE_QUICK_S + 1.0) == 300.0  # one second over: not quick


def test_a_load_without_an_idle_release_changes_nothing(monkeypatch):
    enc = _fresh(monkeypatch)
    enc._backoff_note_load(10.0)                     # no idle release before it
    assert enc._idle_wait() == 300.0 and enc._last_idle_release is None


def test_a_restart_begins_at_the_first_wait(monkeypatch):
    enc = _fresh(monkeypatch)
    _release_then_load(enc, 0.0, 60.0)
    assert enc._idle_wait() == 600.0
    fresh = _fresh(monkeypatch)
    assert fresh._idle_wait_s is None and fresh._idle_wait() == 300.0


def test_a_first_wait_above_the_cap_wins(monkeypatch):
    enc = _fresh(monkeypatch, base="5000")
    assert _release_then_load(enc, 0.0, 60.0) == 5000.0


def test_the_setting_zero_keeps_the_model_resident(monkeypatch):
    monkeypatch.setenv("MESHEMBED_EMBED_IDLE_TTL_S", "0")
    assert E.embed_idle_ttl_s() == 0.0


def test_ttl_zero_given_as_an_argument_is_never_released_even_with_a_first_wait_set(monkeypatch):
    enc = _fresh(monkeypatch)                        # the environment says 300
    enc._cache = OrderedDict([("m1", (_Stub(), "sha-x", 0.0))])
    enc._busy = 0
    enc._lock = threading.RLock()
    enc._last_encode_at = 0.0
    enc._idle_release_off = False
    enc._release_models = lambda names, reason, refs, detail="": pytest.fail("released with ttl=0 given")
    assert enc.release_idle(now=10_000.0, ttl=0) is False


def _releases_per_day(enc, gap_fn, days=3):
    """The rule run over jobs at the times gap_fn() gives: releases in the last day (the release path's own rule)."""
    horizon = days * 86400.0
    t = 0.0
    last_job = None
    loaded = False
    releases = []
    while t < horizon:
        wait = enc._idle_wait()
        if loaded and last_job is not None and (t - last_job) > wait:
            rel = last_job + wait
            releases.append(rel)
            enc._last_idle_release = rel
            loaded = False
        if not loaded:
            enc._backoff_note_load(t)
            loaded = True
        last_job = t
        t += gap_fn()
    return sum(1 for r in releases if r >= horizon - 86400.0)


# The exact values of the design table (Rev 1, section 4): jobs every N minutes, releases on the third day.
TABLE = {6: 0, 11: 0, 20: 0, 34: 0, 36: 39, 60: 23, 120: 11}


@pytest.mark.parametrize("minutes,expected", sorted(TABLE.items()))
def test_the_design_table_exact_values(monkeypatch, minutes, expected):
    enc = _fresh(monkeypatch)
    assert _releases_per_day(enc, lambda: minutes * 60.0) == expected


@pytest.mark.parametrize("minutes", list(range(1, 181)))
def test_no_regular_rhythm_gives_more_than_43_releases_a_day(monkeypatch, minutes):
    enc = _fresh(monkeypatch)
    assert _releases_per_day(enc, lambda: minutes * 60.0) <= 43


def test_a_seeded_random_rhythm_draws_a_new_gap_for_every_job(monkeypatch):
    rng = random.Random(20241224)
    for _ in range(20):
        enc = _fresh(monkeypatch)
        assert _releases_per_day(enc, lambda: rng.randint(60, 10800)) <= 65


def test_the_irregular_worst_case_is_bounded_at_65(monkeypatch):
    # gaps of 301 s and 2,401 s in turn: 63 releases a day (measured on this rule); the bound for irregular work is 65
    enc = _fresh(monkeypatch)
    seq = iter([301.0, 2401.0] * 1000)
    assert _releases_per_day(enc, lambda: next(seq)) <= 65


def test_the_release_path_itself_releases_at_the_wait_and_resets_on_the_quick_return(monkeypatch):
    """release_idle() with a stand-in model: released at 300 s idle, a load 60 s after the release is quick (the wait
    becomes 600 s), and the next release comes at 600 s idle, not earlier. The memory is FIXED here (never the machine's)."""
    monkeypatch.setattr(E, "embed_readings", lambda: (10000.0, 1024.0, 0.0))
    enc = _fresh(monkeypatch)
    released = []
    enc._cache = OrderedDict([("m1", (_Stub(), "sha-x", 0.0))])
    enc._busy = 0
    enc._lock = threading.RLock()
    enc._last_encode_at = 0.0
    enc._idle_release_off = False
    enc._release_models = lambda names, reason, refs, detail="": released.append((tuple(names), reason)) or []
    monkeypatch.setattr(E, "_drop_model", lambda st: None)
    assert enc.release_idle(now=299.0) is False and released == []           # not yet: 299 < 300
    assert enc.release_idle(now=300.0) is True and released == [(("m1",), "idle")]
    # loaded again 60 s after the release (the load's own clock), then used
    enc._backoff_note_load(360.0)
    enc._cache = OrderedDict([("m1", (_Stub(), "sha-x", 0.0))])
    enc._last_encode_at = 360.0
    assert enc._idle_wait() == 600.0
    assert enc.release_idle(now=959.0) is False                              # 599 s idle: not yet
    assert enc.release_idle(now=960.0) is True and released[-1] == (("m1",), "idle")


# ---- 0.3.94 memory rule (a) and the room release (b) ----------------------------------------------------------------

def _stub_enc(monkeypatch, base="300"):
    enc = _fresh(monkeypatch, base)
    enc._cache = OrderedDict([("m1", (_Stub(), "sha-x", 0.0))])
    enc._busy = 0
    enc._lock = threading.RLock()
    enc._last_encode_at = 0.0
    enc._idle_release_off = False
    released = []
    enc._release_models = lambda names, reason, refs, detail="": released.append((tuple(names), reason)) or []
    monkeypatch.setattr(E, "_drop_model", lambda st: None)
    return enc, released


def test_memory_under_the_reserve_counts_the_first_wait(monkeypatch):
    monkeypatch.setattr(E, "embed_readings", lambda: (100.0, 1024.0, 0.0))     # under the reserve
    enc, released = _stub_enc(monkeypatch)
    enc._idle_wait_s = 600.0                                                   # a backoff already in force
    assert enc.release_idle(now=299.0) is False and released == []
    assert enc.release_idle(now=300.0) is True and released == [(("m1",), "idle")]


def test_memory_over_the_reserve_keeps_the_backoff(monkeypatch):
    monkeypatch.setattr(E, "embed_readings", lambda: (5000.0, 1024.0, 0.0))
    enc, released = _stub_enc(monkeypatch)
    enc._idle_wait_s = 600.0
    assert enc.release_idle(now=599.0) is False
    assert enc.release_idle(now=600.0) is True


def test_unreadable_memory_counts_as_short(monkeypatch):
    monkeypatch.setattr(E, "embed_readings", lambda: None)
    enc, released = _stub_enc(monkeypatch)
    enc._idle_wait_s = 600.0
    assert enc.release_idle(now=300.0) is True


def test_a_room_release_takes_only_idle_models_past_the_first_wait_and_sets_no_marker(monkeypatch):
    enc, released = _stub_enc(monkeypatch)
    enc._idle_wait_s = 1200.0
    assert enc.release_for_room(now=299.0) is False and released == []        # not idle past 300 s yet
    assert enc.release_for_room(now=301.0) is True
    assert released == [(("m1",), "room")]
    assert enc._last_idle_release is None and enc._idle_wait() == 1200.0       # not an idle release: no quick return, no change


def test_a_room_release_is_skipped_while_a_request_is_in_flight(monkeypatch):
    enc, released = _stub_enc(monkeypatch)
    enc._busy = 1
    assert enc.release_for_room(now=10_000.0) is False and released == []


def test_a_listed_model_without_room_shortens_a_longer_wait(monkeypatch):
    """auditor-3 13:51:19Z point 2: B is not offered while A holds memory; A is released at the first wait, not the backoff's."""
    monkeypatch.setattr(E, "embed_readings", lambda: (10000.0, 1024.0, 0.0))
    enc, released = _stub_enc(monkeypatch)
    enc._idle_wait_s = 1200.0
    enc._room_missing = frozenset({"B"})
    assert enc.release_idle(now=299.0) is False and released == []
    assert enc.release_idle(now=300.0) is True and released == [(("m1",), "idle")]


def test_a_request_frees_its_own_room_through_encode_one(monkeypatch):
    """auditor-3 13:51:19Z point 1: the request itself is one in flight (encode() raised _busy by one). Model A is idle past
    the first wait, B has no room while A is resident: A is released with reason 'room', then B is loaded and answered."""
    monkeypatch.setattr(E, "_HAVE_ST", True)
    monkeypatch.setattr(E, "embed_readings", lambda: (10000.0, 1024.0, 0.0))
    enc, released = _stub_enc(monkeypatch)
    enc._last_encode_at = time.monotonic() - 10_000.0      # idle for long, whatever the computer's uptime (auditor MAIN 19:52:36Z)
    enc._busy = 1                                          # the request's own count
    enc._size_by_model = {"B": 1024}
    enc._pinned = None
    loaded = []

    class _Model:
        def encode(self, texts, **_kw):
            return [[0.1, 0.2] for _ in texts]

    enc._get_or_load = lambda name: (loaded.append(name) or (_Model(), "sha-b"))
    enc.room = lambda name=None, readings=None: name != "B" or "m1" not in enc._cache
    vecs, _gpu, _sha = enc._encode_one("B", ["x"])
    assert released == [(("m1",), "room")]
    assert loaded == ["B"] and len(vecs) == 1


# ---- auditor-3 13:52:45Z: the missing set counts only models that WOULD fit; the poll test ---------------------------

MiB = E.MIB


def _poll_enc(monkeypatch, avail_mb, size_b_mb, size_c_mb=None):
    enc, released = _stub_enc(monkeypatch)
    enc._room_check = E.embed_room_ok                       # the real room rule, not the test default
    enc._sha_by_model = {"m1": "sha-a", "B": "sha-b"}
    enc._size_by_model = {"m1": int(300 * MiB), "B": int(size_b_mb * MiB)}
    if size_c_mb is not None:
        enc._sha_by_model["C"] = "sha-c"
        enc._size_by_model["C"] = int(size_c_mb * MiB)
    enc._served = None
    state = {"avail": float(avail_mb)}
    monkeypatch.setattr(E, "embed_readings", lambda: (state["avail"], 0.0, 0.0))
    return enc, released, state


def test_the_poll_offers_a_model_back_after_the_release(monkeypatch):
    """auditor-3 13:52:45Z point 2: installed_models(), then release_idle(), then installed_models(): B is missing in the
    first list, released A (the first wait, since B would fit once A is gone), and offered in the second."""
    enc, released, state = _poll_enc(monkeypatch, avail_mb=350.0, size_b_mb=400.0)
    enc._idle_wait_s = 1200.0
    first = [o["model_id"] for o in enc.installed_models()]
    assert first == ["m1"] and enc._room_missing == frozenset({"B"})
    assert enc.release_idle(now=300.0) is True and released == [(("m1",), "idle")]
    state["avail"] = 750.0                                   # A's memory is back
    second = [o["model_id"] for o in enc.installed_models()]
    assert "B" in second


def test_a_model_that_would_fit_once_the_loaded_ones_are_gone_shortens_the_wait(monkeypatch):
    enc, released, state = _poll_enc(monkeypatch, avail_mb=350.0, size_b_mb=400.0)
    enc._idle_wait_s = 1200.0
    enc.installed_models()
    assert enc.release_idle(now=299.0) is False and released == []
    assert enc.release_idle(now=300.0) is True


def test_a_model_that_never_fits_keeps_the_longer_wait(monkeypatch):
    """C is larger than the machine: even with A gone it has no room, so it does not count as missing. B has room now here,
    so only C could shorten the wait."""
    enc, released, state = _poll_enc(monkeypatch, avail_mb=1000.0, size_b_mb=400.0, size_c_mb=5000.0)
    enc._idle_wait_s = 1200.0
    enc.installed_models()
    assert "C" not in enc._room_missing
    assert enc.release_idle(now=300.0) is False and released == []
    assert enc.release_idle(now=1200.0) is True


def test_a_room_release_is_not_made_for_a_model_that_will_not_fit_even_then(monkeypatch):
    enc, released, state = _poll_enc(monkeypatch, avail_mb=350.0, size_b_mb=400.0, size_c_mb=5000.0)
    assert enc.release_for_room(now=10_000.0, own=1, name="C") is False and released == []
    assert enc.release_for_room(now=10_000.0, own=1, name="B") is True and released == [(("m1",), "room")]


def test_the_release_line_names_the_wait_and_why_it_was_shortened(monkeypatch):
    """auditor-3 13:55:07Z point 2: reason=idle wait_s=1200, or wait_s=300 short=reserve|unreadable|room."""
    enc, released, state = _poll_enc(monkeypatch, avail_mb=10000.0, size_b_mb=400.0)
    details = []
    enc._release_models = lambda names, reason, refs, detail="": details.append(detail) or []
    enc._idle_wait_s = 1200.0
    assert enc.release_idle(now=1200.0) is True and details[-1] == "wait_s=1200"
    enc2, released2, state2 = _poll_enc(monkeypatch, avail_mb=100.0, size_b_mb=400.0)
    details2 = []
    enc2._release_models = lambda names, reason, refs, detail="": details2.append(detail) or []
    enc2._idle_wait_s = 1200.0
    enc2._room_missing = frozenset()
    monkeypatch.setattr(E, "embed_readings", lambda: (100.0, 1024.0, 0.0))     # under the reserve
    assert enc2.release_idle(now=300.0) is True and details2[-1] == "wait_s=300 short=reserve"
