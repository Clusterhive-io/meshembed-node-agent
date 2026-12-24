"""SERVE-START-RECORD-RACE (auditor-3 15:46:48Z and 15:49:05Z, MAIN 15:46:49Z, 15:47:12Z, 15:49:01Z).

A start queued with --no-block is not "activating" for a few milliseconds, and an older server may still be
"deactivating" when a new start waits. The launcher's record must stay while systemd has a job queued or running
for the unit; it is cleared only when systemd has neither. Systemd is asked for the state and the job in one call
(`show -p ActiveState -p Job`); no number of seconds. Stand-ins only: no systemd is called here. The 200-starts run
on a real systemd is a host check and is not in this file.
"""
import json
import subprocess
from pathlib import Path

import pytest

from meshembed_node import serve_launch as L

pytestmark = pytest.mark.unit


class _Show:
    """The answer of `systemctl show -p ActiveState -p Job <unit>`, or a failure of the call."""

    def __init__(self, monkeypatch, out=None, rc=0, raises=None):
        self.calls = []

        def fake_run(argv, **kw):
            self.calls.append(argv)
            if raises is not None:
                raise raises
            return subprocess.CompletedProcess(argv, rc, stdout=out or "", stderr="")
        monkeypatch.setattr(L.subprocess, "run", fake_run)


def _state(state: str, job: str = "0") -> str:
    return f"ActiveState={state}\nJob={job}\n"


@pytest.mark.parametrize("out, expect", [
    (_state("inactive", "42"), True),        # a start queued, not yet activating: the record stays
    (_state("deactivating", "42"), True),    # an older server ending while the new start waits: stays
    (_state("activating"), True),            # starting (ExecStartPre hashing): stays
    (_state("active"), True),
    (_state("reloading"), True),
    (_state("inactive"), False),             # nothing running, nothing queued: cleared
    (_state("failed"), False),               # a start that failed at once: cleared at once
    (_state("deactivating"), False),         # ending, no job: cleared
    (_state("inactive", ""), False),         # an empty Job is no job
])
def test_the_unit_counts_as_running_only_while_systemd_has_it_or_a_job(monkeypatch, out, expect):
    _Show(monkeypatch, out=out)
    assert L._unit_active("meshembed-serve") is expect


def test_one_call_asks_for_the_state_and_the_job(monkeypatch):
    s = _Show(monkeypatch, out=_state("inactive"))
    L._unit_active("meshembed-serve")
    assert s.calls == [["systemctl", "show", "-p", "ActiveState", "-p", "Job", "meshembed-serve.service"]]


@pytest.mark.parametrize("kw", [{"rc": 1}, {"out": "garbage"}, {"raises": OSError("no systemctl")}])
def test_an_answer_that_cannot_be_read_keeps_the_record(monkeypatch, kw):
    _Show(monkeypatch, **kw)
    assert L._unit_active("meshembed-serve") is True


def _record(state: Path, at: int) -> None:
    (state / "running.json").write_text(json.dumps({"plan_id": "sp-race", "unit": L.UNIT, "at": at, "fields": None}))


def _run(state: Path, now: float, active: bool, monkeypatch) -> dict:
    monkeypatch.setattr(L, "run_once", lambda *a, **k: "no_request")   # no request to handle: only the clearing rule runs
    monkeypatch.setattr(L, "maybe_prune", lambda *a, **k: None)
    L.run(state / "request.json", "owner", state=state, max_rounds=1,
          unit_active=lambda unit: active, now=now)
    return json.loads((state / "running.json").read_text())


def test_a_record_of_a_queued_start_is_kept_however_young_or_old(tmp_path, monkeypatch):
    now = 1_000_000.0
    _record(tmp_path, int(now) - 1)                       # just written: no minimum age, the systemd answer decides
    assert _run(tmp_path, now, True, monkeypatch)["plan_id"] == "sp-race"


def test_a_record_is_cleared_at_once_when_systemd_has_no_job_and_the_unit_is_not_active(tmp_path, monkeypatch):
    now = 1_000_000.0
    _record(tmp_path, int(now) - 1)                       # no age rule: a start that failed at once is cleared now
    assert _run(tmp_path, now, False, monkeypatch)["plan_id"] is None


def test_an_old_record_of_an_active_unit_is_never_cleared(tmp_path, monkeypatch):
    now = 1_000_000.0
    _record(tmp_path, int(now) - 10_000)
    assert _run(tmp_path, now, True, monkeypatch)["plan_id"] == "sp-race"
