"""T89-3 (P-1): split_handoff.probe_overlay_alive tells the probe retry loop whether THIS plan's overlay is still up.

It is true only when all three hold: meshdi0 exists, the launcher's applied.json still names this plan, and last-result.json still
reads {plan_id, probe_overlay_up}. The root records are read-only for the daemon, and a missing, torn or foreign record is False."""
from __future__ import annotations

import json
import socket

import pytest

from meshembed_node import split_handoff as H

pytestmark = pytest.mark.unit

PID = "sp-probe0000000000000000000"


def _state(tmp_path, *, applied=None, last=None):
    if applied is not None:
        (tmp_path / "applied.json").write_text(json.dumps(applied))
    if last is not None:
        (tmp_path / "last-result.json").write_text(json.dumps(last))
    return tmp_path


def _up(monkeypatch, present=True):
    def fake(name):
        if name != "meshdi0":
            raise AssertionError(f"unexpected interface {name}")
        if not present:
            raise OSError(19, "No such device")
        return 7
    monkeypatch.setattr(socket, "if_nametoindex", fake)


def test_true_only_when_all_three_hold(tmp_path, monkeypatch):
    _up(monkeypatch)
    sd = _state(tmp_path, applied={"plan_id": PID}, last={"plan_id": PID, "code": "probe_overlay_up"})
    assert H.probe_overlay_alive(PID, state_dir=sd) is True


def test_false_after_teardown_while_last_result_still_says_up(tmp_path, monkeypatch):
    """The shape split_launch._teardown_plan leaves: applied.json = {} and last-result.json untouched."""
    _up(monkeypatch)
    sd = _state(tmp_path, applied={}, last={"plan_id": PID, "code": "probe_overlay_up"})
    assert H.probe_overlay_alive(PID, state_dir=sd) is False


def test_false_when_applied_names_another_plan(tmp_path, monkeypatch):
    _up(monkeypatch)
    sd = _state(tmp_path, applied={"plan_id": "sp-other"}, last={"plan_id": PID, "code": "probe_overlay_up"})
    assert H.probe_overlay_alive(PID, state_dir=sd) is False


def test_false_when_meshdi0_is_absent(tmp_path, monkeypatch):
    _up(monkeypatch, present=False)
    sd = _state(tmp_path, applied={"plan_id": PID}, last={"plan_id": PID, "code": "probe_overlay_up"})
    assert H.probe_overlay_alive(PID, state_dir=sd) is False


def test_false_when_a_later_request_replaced_last_result(tmp_path, monkeypatch):
    _up(monkeypatch)
    sd = _state(tmp_path, applied={"plan_id": PID}, last={"plan_id": PID, "code": "refused"})
    assert H.probe_overlay_alive(PID, state_dir=sd) is False
    other = tmp_path / "other"
    other.mkdir()
    sd2 = _state(other, applied={"plan_id": PID}, last={"plan_id": "sp-other", "code": "probe_overlay_up"})
    assert H.probe_overlay_alive(PID, state_dir=sd2) is False


def test_missing_or_torn_records_are_false(tmp_path, monkeypatch):
    _up(monkeypatch)
    assert H.probe_overlay_alive(PID, state_dir=tmp_path) is False                 # neither file exists
    (tmp_path / "applied.json").write_text("{not json")
    (tmp_path / "last-result.json").write_text(json.dumps([PID]))                   # not an object
    assert H.probe_overlay_alive(PID, state_dir=tmp_path) is False


def test_a_non_string_plan_id_is_false(tmp_path, monkeypatch):
    _up(monkeypatch)
    sd = _state(tmp_path, applied={"plan_id": None}, last={"plan_id": None, "code": "probe_overlay_up"})
    assert H.probe_overlay_alive(None, state_dir=sd) is False       # type: ignore[arg-type]
