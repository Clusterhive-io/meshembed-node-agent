"""N-G19 (auditor-3 23:22:46Z; auditor MAIN 23:14/23:16): a failed probe round is logged as a warning with the error TYPE and
the HTTP status (never the text), at most once an hour per type-and-status; a backend without the split part (404) stays at
debug. Tests use a real requests.HTTPError that carries a requests.Response, as the node's requests calls raise it."""
from __future__ import annotations

import logging

import pytest
import requests

from meshembed_node import probe as P

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    monkeypatch.setattr(P, "_WARNED_AT", {})


def _http(status: int, text: str = "secret body 10.1.2.3") -> requests.HTTPError:
    r = requests.Response()
    r.status_code = status
    r._content = text.encode()
    return requests.HTTPError(f"{status} Client Error", response=r)


def _warnings(caplog):
    return [r.getMessage() for r in caplog.records if r.levelno == logging.WARNING]


def test_a_500_is_a_warning_with_its_type_and_status_and_never_the_text(caplog):
    with caplog.at_level(logging.DEBUG, logger=P.log.name):
        P.report_cycle_failure(_http(500), now=0.0)
    w = _warnings(caplog)
    assert len(w) == 1 and "HTTPError" in w[0] and "status=500" in w[0]
    assert "secret" not in w[0] and "10.1.2.3" not in w[0]


def test_the_same_type_and_status_within_an_hour_is_not_warned_again_but_a_401_after_a_500_is(caplog):
    with caplog.at_level(logging.DEBUG, logger=P.log.name):
        P.report_cycle_failure(_http(500), now=0.0)
        P.report_cycle_failure(_http(500), now=60.0)
        P.report_cycle_failure(_http(401), now=120.0)
        P.report_cycle_failure(_http(500), now=3700.0)
    w = _warnings(caplog)
    assert sum("status=500" in x for x in w) == 2, "once at 0 s, again after an hour"
    assert sum("status=401" in x for x in w) == 1, "a 401 is not hidden by a 500 for an hour"


def test_a_404_from_a_backend_without_the_split_part_stays_at_debug(caplog):
    with caplog.at_level(logging.DEBUG, logger=P.log.name):
        P.report_cycle_failure(_http(404), now=0.0)
    assert not _warnings(caplog)
    assert [r for r in caplog.records if r.levelno == logging.DEBUG]


def test_the_loop_itself_reports_a_failed_round_as_a_warning(caplog, monkeypatch):
    import threading
    stop = threading.Event()
    monkeypatch.setattr(P, "INTERVAL_S", 0.01)
    monkeypatch.setattr(P, "overlay_cycle", lambda *a, **k: None)

    def failing_round(*a, **k):
        stop.set()
        raise _http(500)
    monkeypatch.setattr(P, "run_once", failing_round)
    with caplog.at_level(logging.DEBUG, logger=P.log.name):
        P.loop(lambda *a, **k: {}, "n-test", stop, clock=lambda: 0.0, post_dated=lambda *a, **k: None)
    assert any("status=500" in x for x in _warnings(caplog))


def test_a_good_round_says_its_count_and_method_and_no_address(caplog):
    with caplog.at_level(logging.DEBUG, logger=P.log.name):
        P.note_good_round(3, "icmp")
        P.note_good_round(2, "tcp")
    lines = [r.getMessage() for r in caplog.records if "probe round ok" in r.getMessage()]
    assert lines == ["probe round ok peers=3 method=icmp", "probe round ok peers=2 method=tcp"]
    assert not any("10." in x or "192.168" in x for x in lines), "no address in the line"


def test_the_method_of_a_measurement_is_remembered_tcp_when_icmp_is_refused(monkeypatch):
    monkeypatch.setattr(P, "_tcp_rtts", lambda *a, **k: [1.0, 2.0])
    rtt = P.measure("10.9.8.7", icmp_socket=lambda: None)
    assert rtt is not None
    assert P._LAST_METHOD == "tcp"
