"""OS-UPDATE-RESTARTS-AGENT, the caller's helpers (auditor-3 23:01:02Z, auditor MAIN 23:01:04Z, points 3 and 4; 22:59:38Z, 5):
the state file is read as missing ({}), broken (last_restart = now: never empty, which would mean "never"), or good; it is
written before the process leaves, through a temporary file and os.replace; a write that fails means no leave and one line.
The quiet moment needs every condition; the leave code is neither 0 nor 75; systemd is the INVOCATION_ID of its own."""
import json
import pytest

from meshembed_node import os_restart_caller as C

pytestmark = pytest.mark.unit
NOW = 1_000_000.0


def test_a_missing_state_file_is_an_empty_state(tmp_path):
    assert C.load_state(tmp_path / "os_restart.json", NOW) == {}


def test_a_broken_state_file_is_handed_in_as_just_made_never_as_empty(tmp_path):
    p = tmp_path / "os_restart.json"
    p.write_text("{not json", encoding="utf-8")
    assert C.load_state(p, NOW) == {"last_restart": NOW}


def test_a_good_state_file_is_read(tmp_path):
    p = tmp_path / "os_restart.json"
    p.write_text(json.dumps({"first_sign": NOW - 60, "last_restart": None}), encoding="utf-8")
    assert C.load_state(p, NOW) == {"first_sign": NOW - 60, "last_restart": None}


def test_the_state_is_saved_whole_or_not_at_all(tmp_path):
    p = tmp_path / "os_restart.json"
    assert C.save_state(p, {"last_restart": NOW}) is True
    assert json.loads(p.read_text(encoding="utf-8")) == {"last_restart": NOW}
    assert not any(x.name.endswith(".tmp") for x in tmp_path.iterdir())


def test_a_failed_save_says_no_leave(tmp_path, monkeypatch, caplog):
    p = tmp_path / "os_restart.json"
    def boom(*a, **k):
        raise OSError("disk full")
    monkeypatch.setattr(C.os, "replace", boom)
    with caplog.at_level("WARNING"):
        assert C.save_state(p, {"last_restart": NOW}) is False
    assert any("os_restart_state_error" in r.getMessage() for r in caplog.records)   # on the log, no restart


@pytest.mark.parametrize("kw,missing", [
    (dict(held=True), "held"),
    (dict(split_share=True), "split_share"),
    (dict(delegated=True), "delegated"),
    (dict(between_questions=False), "between_questions"),
])
def test_the_quiet_moment_needs_every_condition(kw, missing):
    base = dict(held=False, split_share=False, delegated=False, between_questions=True)
    assert C.quiet_moment(**base) is True
    assert C.quiet_moment(**dict(base, **kw)) is False


def test_the_leave_code_is_neither_0_nor_75():
    assert C.LEAVE_CODE not in (0, 75) and C.LEAVE_CODE > 0




def test_bytes_that_are_no_text_are_a_broken_file_not_a_crash(tmp_path):
    # auditor-3 23:47:18Z, 1: a half-written disk block reads as bytes that are no text
    p = tmp_path / "os_restart.json"
    p.write_bytes(b"\xff\xfe\x00")
    assert C.load_state(p, NOW) == {"last_restart": NOW}


def test_a_broken_file_is_logged_once_through_the_log_not_print(tmp_path, caplog):
    # auditor-3 23:47:18Z, 2
    p = tmp_path / "os_restart.json"
    p.write_text("{broken", encoding="utf-8")
    with caplog.at_level("WARNING"):
        C.load_state(p, NOW)
    assert any("os_restart_state_broken" in r.getMessage() for r in caplog.records)


def test_systemd_by_its_own_process_number_when_systemd_exec_pid_is_there():
    # auditor-3 23:47:18Z, 3: INVOCATION_ID alone is inherited by a shell started by hand under systemd
    import os
    assert C.under_systemd({"SYSTEMD_EXEC_PID": str(os.getpid()), "INVOCATION_ID": "x"}) is True
    assert C.under_systemd({"SYSTEMD_EXEC_PID": "1", "INVOCATION_ID": "x"}) is False
    assert C.under_systemd({"INVOCATION_ID": "x"}) is True          # older systemd: INVOCATION_ID decides
    assert C.under_systemd({}) is False
