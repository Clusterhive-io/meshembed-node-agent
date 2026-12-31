"""The Windows launcher's fifth piece (rev 2): the watch's pure parts (pure; runs on any machine)."""
import math
import threading

import pytest

from meshembed_node import win_launch_watch as W
from meshembed_node.serve_plan import MAX_LIFETIME_S

pytestmark = pytest.mark.unit

NOW, MONO = 1_000_000.0, 500.0


def _w(expires=NOW + 600):
    return W.Watch(expires, NOW, MONO)


# ---- A1: a missed health answer is reported, never an end
def test_a_missed_health_answer_is_reported_and_never_ends_the_server():
    assert W.health_report(False) == W.UNIT_NOT_ANSWERING
    assert W.health_report(None) is None and W.health_report(True) is None
    assert "watch_failed" not in W.STOP_REASONS
    assert W.stop_reason(NOW + 1, MONO + 1, _w(), child_alive=True) is None


# ---- A2: an equal expiry is True and nothing moves; a refused renewal is False
def test_an_equal_expiry_renews_to_true_and_moves_nothing():
    w = _w()
    assert w.renew(NOW + 600, NOW + 1, MONO + 1, verified=True) is True
    assert w.expires_at == NOW + 600 and w.renewed == 0


def test_an_earlier_expiry_is_refused_with_false():
    w = _w()
    assert w.renew(NOW + 300, NOW + 1, MONO + 1, verified=True) is False
    assert w.expires_at == NOW + 600


# ---- A3: the renewal moves the timer only for a verified plan
def test_a_renewal_of_an_unverified_plan_moves_nothing():
    w = _w()
    assert w.renew(NOW + 3000, NOW + 1, MONO + 1, verified=False) is False
    assert w.expires_at == NOW + 600


def test_a_verified_renewal_in_place_moves_only_the_timer():
    w = _w()
    assert w.renew(NOW + 3000, NOW + 1, MONO + 1, verified=True) is True
    assert w.expires_at == NOW + 3000 and w.renewed == 1


# ---- B4: whole finite seconds only, within the server's longest plan
@pytest.mark.parametrize("bad", [float("nan"), float("inf"), float("-inf"), NOW + 0.5, "123", True, None])
def test_an_expiry_that_is_not_a_whole_finite_number_is_refused_at_the_start(bad):
    with pytest.raises(ValueError):
        W.Watch(bad, NOW, MONO)


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), NOW + 0.5, "99", None])
def test_a_renewal_that_is_not_a_whole_finite_number_is_false(bad):
    w = _w()
    assert w.renew(bad, NOW + 1, MONO + 1, verified=True) is False
    assert w.expires_at == NOW + 600


def test_an_expiry_further_than_the_longest_plan_is_refused():
    with pytest.raises(ValueError):
        W.Watch(NOW + MAX_LIFETIME_S + 1, NOW, MONO)
    w = _w()
    assert w.renew(NOW + MAX_LIFETIME_S + 1, NOW, MONO, verified=True) is False


def test_the_longest_plan_is_the_servers_own_figure():
    assert MAX_LIFETIME_S == 6 * 3600 + 120


def test_a_nan_expiry_never_becomes_a_server_without_an_end():
    with pytest.raises(ValueError):
        W.Watch(float("nan"), NOW, MONO)


# ---- B5: once due, always due; a renewal after the expiry is refused
def test_once_due_always_due_and_a_later_renewal_is_refused():
    w = _w(NOW + 10)
    assert w.due(NOW + 20, MONO + 20) is True
    assert w.renew(NOW + 3000, NOW + 21, MONO + 21, verified=True) is False
    assert w.due(NOW + 5, MONO + 5) is True, "due stays due even if a clock says otherwise"


# ---- B6: the wall clock and the monotonic clock: whichever is due first
def test_a_clock_set_back_does_not_extend_the_plan():
    w = _w(NOW + 600)
    assert w.due(NOW - 86400, MONO + 600) is True, "the monotonic clock says the time is up, the wall clock is back a day"


def test_the_plan_is_due_on_the_wall_clock_too():
    assert _w(NOW + 600).due(NOW + 600, MONO) is True
    assert _w(NOW + 600).due(NOW + 599, MONO) is False


# ---- stop order and the closed words
def test_the_stop_order_is_revoked_then_ended_then_expired():
    assert W.stop_reason(NOW + 20, MONO + 20, _w(NOW + 10), child_alive=False, revoked=True) == "plan_revoked"
    assert W.stop_reason(NOW + 20, MONO + 20, _w(NOW + 10), child_alive=False) == "server_ended"
    assert W.stop_reason(NOW + 20, MONO + 20, _w(NOW + 10), child_alive=True) == "plan_expired"
    assert W.stop_reason(NOW + 1, MONO + 1, _w(NOW + 10), child_alive=True) is None


def test_every_stop_reason_is_a_closed_word_and_launcher_stopped_is_listed():
    for r in ("plan_expired", "plan_revoked", "server_ended", "launcher_stopped"):
        assert r in W.STOP_REASONS


def test_the_exit_code_becomes_a_family_word():
    assert W.exit_family(0) == "clean" and W.exit_family(1) == "other" and W.exit_family(None) == "unknown"


# ---- D8: the output keeper under a lock; the question gate (D9)
def test_the_output_is_kept_only_while_loading_and_the_last_bytes_are_kept():
    k = W.OutputKeeper(keep_bytes=16)
    data = b"loading model layers ........ done, serving on socket"
    k.feed(data)
    assert k.total == len(data) and k.kept == 16
    assert k.saw(data[-16:]) is True and k.saw(b"loading") is False


def test_stop_keeping_discards_what_was_kept_at_once_and_no_question_may_go_while_keeping():
    k = W.OutputKeeper()
    k.feed(b"Say hello in one word.")
    assert W.may_send_question(k) is False and k.saw(b"hello") is True
    k.stop_keeping()
    assert W.may_send_question(k) is True and k.kept == 0 and k.saw(b"hello") is False


def test_no_piece_of_the_output_is_kept_after_the_stop_even_with_two_threads():
    k = W.OutputKeeper(keep_bytes=64)
    stopped = threading.Event()

    def writer():
        for _ in range(2000):
            k.feed(b"x" * 8)
            if stopped.is_set():
                k.feed(b"after-the-stop")
    t = threading.Thread(target=writer)
    t.start()
    k.stop_keeping()
    stopped.set()
    t.join()
    assert k.kept == 0 and k.saw(b"after-the-stop") is False


def test_nothing_kept_appears_in_the_keeper_as_text():
    k = W.OutputKeeper()
    k.feed(b"made-up-secret-text")
    assert "made-up-secret-text" not in repr(k) and "made-up-secret-text" not in str(k)


def test_the_keeper_writes_no_file(monkeypatch):
    opened = []
    real_open = open

    def spy(*a, **kw):
        opened.append(a)
        return real_open(*a, **kw)

    monkeypatch.setattr("builtins.open", spy)
    k = W.OutputKeeper()
    k.feed(b"output")
    k.stop_keeping()
    assert opened == []


def test_a_clock_set_back_never_counts_more_seconds_than_the_plan_has():
    w = _w(NOW + 600)
    assert w.seconds_left(NOW - 86400, MONO + 500) == 100, "the monotonic count is the smaller one"
