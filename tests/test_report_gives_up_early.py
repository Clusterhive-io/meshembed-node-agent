"""REPORT-GIVES-UP-EARLY (developer, 2026-12-26; auditor-3's row): a finished report is re-sent until shortly before its
item's own budget (received_at plus timeout_seconds), not only three times. Without a budget the old schedule stays.
The real _report runs with a fake clock and a fake network: no sleep, no socket."""
import pytest
import requests

from meshembed_node import worker
from meshembed_node.config import Config

pytestmark = pytest.mark.unit


def test_the_pauses_keep_going_only_when_there_is_a_budget():
    assert list(worker._report_pauses(False)) == [2.0, 4.0, 8.0, None]
    budgeted = worker._report_pauses(True)
    assert [next(budgeted) for _ in range(6)] == [2.0, 4.0, 8.0, 8.0, 8.0, 8.0]


class _Clock:
    def __init__(self):
        self.now = 0.0

    def monotonic(self):
        return self.now

    def time(self):
        return self.now

    def perf_counter(self):
        return self.now

    def sleep(self, s):
        self.now += float(s)


class _Resp:
    status_code = 200

    def raise_for_status(self):
        return None


def _cfg(monkeypatch):
    monkeypatch.setenv("MESHEMBED_BACKEND", "http://backend.invalid")
    monkeypatch.setenv("MESHEMBED_NODE_API_KEY", "k")
    monkeypatch.setenv("MESHEMBED_NODE_ID", "n")
    cfg = Config()
    cfg.node_privkey = None                      # no signature in this test
    return cfg


def _run(monkeypatch, *, outage_s, received_at, timeout_s):
    clock = _Clock()
    monkeypatch.setattr(worker, "time", clock)
    calls = []

    def fake_post(url, json=None, headers=None, timeout=None, allow_redirects=None):
        calls.append(clock.now)
        if clock.now < outage_s:
            raise requests.ConnectionError("network away")
        return _Resp()

    monkeypatch.setattr(worker.requests, "post", fake_post)
    assignment = {"job_id": "j-1", "subjob_id": "s-1", "chunk_index": 0, "callback_token": "t",
                      "timeout_seconds": timeout_s}
    ok = worker._report(_cfg(monkeypatch), assignment, [[0.1, 0.2]], 0.1, 10, None,
                        received_at=received_at)
    return ok, calls


def test_an_outage_inside_the_budget_is_bridged_by_one_answer_counted_once(monkeypatch):
    ok, calls = _run(monkeypatch, outage_s=60, received_at=0.0, timeout_s=120)
    assert ok is True
    assert len(calls) > 4, "the old schedule gave up after four attempts"
    assert calls[-1] < 120, "the answer went in before the budget ended"


def test_an_outage_longer_than_the_budget_gives_up_as_before(monkeypatch):
    ok, calls = _run(monkeypatch, outage_s=500, received_at=0.0, timeout_s=120)
    assert ok is False
    assert calls[-1] < 120


def test_without_a_budget_the_old_three_resends_stay(monkeypatch):
    ok, calls = _run(monkeypatch, outage_s=60, received_at=None, timeout_s=120)
    assert ok is False
    assert len(calls) == 4


def test_a_long_outage_writes_four_tries_then_every_tenth_and_one_end_line(monkeypatch, caplog):
    """auditor-3 (12-26 13:56:15Z): a long outage must not write a line per try (an hour's piece gave 450)."""
    import logging
    caplog.set_level(logging.WARNING, logger="meshembed_node.worker")
    ok, calls = _run(monkeypatch, outage_s=10000, received_at=0.0, timeout_s=3600)
    assert ok is False
    retry_lines = [r for r in caplog.records if "retrying in" in r.getMessage()]
    end_lines = [r for r in caplog.records if "report_result failed" in r.getMessage()]
    assert len(calls) > 100, "the budget allowed many tries"
    expected = sum(1 for n in range(1, len(calls)) if n <= 4 or n % 10 == 0)   # a retry line per try n that is retried
    assert len(retry_lines) == expected, f"{len(retry_lines)} retry lines, expected {expected} for {len(calls)} tries"
    assert len(end_lines) == 1 and f"after {len(calls)} tries" in end_lines[0].getMessage()
