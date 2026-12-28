"""EMBED-ROOM-FLAP (developer, 2026-12-26; auditor-3): a model that has dropped out comes back only with a 25 % margin on
its need; the first offer after a start and staying offered have none. The real Encoder offer, with a model of 470 MiB and
a reserve of 1,024 MiB; no model is loaded."""
import threading

import pytest

from meshembed_node import encoder as enc

pytestmark = pytest.mark.unit
MIB = 1024 * 1024
A = "intfloat/flap-a"


def _encoder():
    e = enc.Encoder.__new__(enc.Encoder)
    e._cache = {}
    e._lock = threading.RLock()
    e._size_by_model = {A: 470 * MIB}
    e._room_check = enc.embed_room_ok
    e._room_logged = frozenset()
    e._room_missing = frozenset()
    return e


def _offered(e, avail_over_reserve_mb):
    readings = (1024.0 + avail_over_reserve_mb, 1024.0, 0.0)           # (available, reserve, headroom) in MB
    out = e._offer_with_room([{"model_id": A, "sha": "s", "last_used_at": 0.0}], readings)
    return [o["model_id"] for o in out]


@pytest.fixture(autouse=True)
def _room_on(monkeypatch):
    monkeypatch.setenv("MESHEMBED_EMBED_ROOM_CHECK", "1")


def test_the_first_offer_after_a_start_has_no_margin():
    e = _encoder()
    assert _offered(e, 480) == [A]                       # 480 >= 470: enough, no margin asked


def test_staying_offered_has_no_margin():
    e = _encoder()
    _offered(e, 480)
    assert _offered(e, 480) == [A]                       # still 480: stays


def test_dropping_out_then_coming_back_needs_the_margin():
    e = _encoder()
    _offered(e, 480)                                     # offered first
    assert _offered(e, 400) == []                        # below need: out
    assert _offered(e, 480) == []                        # 480 >= 470 but < 1.25 x 470 = 587.5: still out
    assert _offered(e, 600) == [A]                       # 600 >= 587.5: back


def test_a_model_that_never_had_room_is_not_held_to_the_margin_on_its_first_offer():
    e = _encoder()
    assert _offered(e, 100) == []
    assert _offered(e, 480) == [A]                       # first time it is offered: no margin


def test_the_margin_is_off_with_the_room_check_switched_off(monkeypatch):
    monkeypatch.setenv("MESHEMBED_EMBED_ROOM_CHECK", "0")
    e = _encoder()
    assert _offered(e, 0) == [A]                         # no room question at all


def test_one_failed_reading_is_not_a_drop_out(monkeypatch):
    """auditor-3 (12-26 13:56:15Z): a failed reading offers nothing in that poll, and the next good reading at 480 offers
    the model again without the margin (red on the version without the repair)."""
    e = _encoder()
    _offered(e, 480)                                      # offered
    out = e._offer_with_room([{"model_id": A, "sha": "s", "last_used_at": 0.0}], None)
    assert out == []                                      # no reading: nothing offered, as today
    assert _offered(e, 480) == [A]                        # the next good reading: back, no margin


def test_a_split_share_that_comes_and_goes_keeps_the_margin_on_the_way_back():
    """With a split's share on the machine (headroom not 0 for some polls): the margin on the way back is meant."""
    e = _encoder()

    def _poll(avail_over_reserve, headroom):
        readings = (1024.0 + avail_over_reserve, 1024.0, headroom)
        return [o["model_id"] for o in e._offer_with_room(
            [{"model_id": A, "sha": "s", "last_used_at": 0.0}], readings)]

    assert _poll(480, 0.0) == [A]                         # offered, no split share
    assert _poll(480, 300.0) == []                        # a split share takes 300: out
    assert _poll(480, 0.0) == []                          # room is 480 again, but the margin is asked: 480 < 587.5
    assert _poll(600, 0.0) == [A]                         # 600 >= 587.5: back
