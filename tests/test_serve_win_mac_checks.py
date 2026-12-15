"""WIN-MAC-SERVE PR 2: the pure checks (design rev 3, D1-D5, W2, W10). Unit tier (pytestmark below)."""
from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from meshembed_node import serve_win_mac_checks as C

pytestmark = pytest.mark.unit

GIB = C.GIB


def _req(tmp_path, doc=None, raw=None, mode=0o600, name="req.json"):
    p = tmp_path / name
    p.write_bytes(raw if raw is not None else json.dumps(doc or {"action": "start", "plan_ref": "p1"}).encode())
    os.chmod(p, mode)
    return str(p)


def test_good_request_is_read(tmp_path):
    p = _req(tmp_path)
    assert C.read_request(p, expected_owner_uid=os.getuid())["plan_ref"] == "p1"


def test_request_owner_must_be_the_expected_uid(tmp_path):
    with pytest.raises(C.RequestRefused, match="request_wrong_owner"):
        C.read_request(_req(tmp_path), expected_owner_uid=os.getuid() + 1)


def test_symlink_request_is_refused_not_followed(tmp_path):
    real = _req(tmp_path, name="real.json")
    link = tmp_path / "link.json"
    os.symlink(real, link)
    with pytest.raises(C.RequestRefused, match="request_not_regular"):
        C.read_request(str(link), expected_owner_uid=os.getuid())


def test_hardlinked_request_is_refused(tmp_path):
    p = _req(tmp_path)
    os.link(p, tmp_path / "second.json")
    with pytest.raises(C.RequestRefused, match="request_not_regular"):
        C.read_request(p, expected_owner_uid=os.getuid())


@pytest.mark.parametrize("doc", [
    {"action": "start", "plan_ref": "p1", "memory_max_gb": 64},        # a host value smuggled in: not in the closed schema
    {"action": "start"},                                                # missing key
    ["not", "a", "dict"],
])
def test_request_schema_is_closed(tmp_path, doc):
    with pytest.raises(C.RequestRefused, match="request_schema"):
        C.read_request(_req(tmp_path, doc=doc), expected_owner_uid=os.getuid())


def test_oversize_and_non_json_requests_are_refused(tmp_path):
    with pytest.raises(C.RequestRefused, match="request_too_large"):
        C.read_request(_req(tmp_path, raw=b"x" * (C.REQUEST_MAX_BYTES + 1)), expected_owner_uid=os.getuid())
    with pytest.raises(C.RequestRefused, match="request_not_json"):
        C.read_request(_req(tmp_path, raw=b"{not json"), expected_owner_uid=os.getuid())


def test_missing_request_is_refused(tmp_path):
    with pytest.raises(C.RequestRefused, match="request_missing"):
        C.read_request(str(tmp_path / "nope.json"), expected_owner_uid=os.getuid())


def _fake(mode, uid=0, dev=1, ino=1):
    return SimpleNamespace(st_mode=mode, st_uid=uid, st_dev=dev, st_ino=ino, st_nlink=1, st_size=0)


def _root_tree(monkeypatch, file_mode=0o600, parent_mode=0o755, file_uid=0, parent_uid=0):
    real = C.os.lstat
    def lstat(p):
        if str(p).endswith("parent-dir"):
            return _fake(stat.S_IFDIR | parent_mode, uid=parent_uid)
        if str(p).endswith("trust-file"):
            return _fake(stat.S_IFREG | file_mode, uid=file_uid)
        return real(p)
    monkeypatch.setattr(C.os, "lstat", lstat)


def test_trust_state_non_root_owner_is_a_violation(tmp_path):
    f = tmp_path / "node-id"
    f.write_text("x")
    os.chmod(f, 0o600)
    assert f"{f}:not_root_owned" in C.trust_state_ok([str(f)], daemon_uid=os.getuid())   # and the parent is not root either


def test_trust_state_group_or_world_writable_file_is_a_violation(monkeypatch, tmp_path):
    d = tmp_path / "parent-dir"
    d.mkdir()
    f = d / "trust-file"
    f.write_text("x")
    _root_tree(monkeypatch, file_mode=0o664)
    assert C.trust_state_ok([str(f)], daemon_uid=1001) == [f"{f}:group_or_other_writable"]


def test_trust_state_group_writable_parent_is_a_violation(monkeypatch, tmp_path):
    d = tmp_path / "parent-dir"
    d.mkdir()
    f = d / "trust-file"
    f.write_text("x")
    _root_tree(monkeypatch, parent_mode=0o775)
    assert C.trust_state_ok([str(f)], daemon_uid=1001) == [f"{f}:parent_not_admin_only"]


def test_trust_state_root_owned_file_in_a_root_parent_passes(monkeypatch, tmp_path):
    d = tmp_path / "parent-dir"
    d.mkdir()
    f = d / "trust-file"
    f.write_text("x")
    _root_tree(monkeypatch)
    assert C.trust_state_ok([str(f)], daemon_uid=1001) == []


def test_trust_state_missing_file_fails(tmp_path):
    assert C.trust_state_ok([str(tmp_path / "absent")], daemon_uid=1001) == [f"{tmp_path / 'absent'}:missing"]


def test_trust_state_is_refused_on_windows(monkeypatch):
    monkeypatch.setattr(C.os, "name", "nt")
    assert C.trust_state_ok(["C:\\x"], daemon_uid=1001) == ["unsupported_platform"]


def test_request_swapped_between_lstat_and_open_is_refused(tmp_path, monkeypatch):
    """P2-1: a different file returned by the open is request_changed, and nothing is parsed."""
    good = _req(tmp_path, name="good.json")
    other = _req(tmp_path, doc={"action": "start", "plan_ref": "evil"}, name="other.json")
    real_open = C.os.open
    monkeypatch.setattr(C.os, "open", lambda path, flags, *a: real_open(other, flags, *a))
    with pytest.raises(C.RequestRefused, match="request_changed"):
        C.read_request(good, expected_owner_uid=os.getuid())


def test_local_limits_come_from_this_node_only():
    lim = C.local_limits(16 * GIB, 8)
    assert lim == {"memory_max_bytes": 12 * GIB, "threads": 6, "cpu_quota_percent": 600}   # min(15 GiB, 3/4 of 16)
    assert C.local_limits(16 * GIB, 8, available_bytes=4 * GIB)["memory_max_bytes"] == 3 * GIB  # available - 1 GiB
    # D1: there is no plan parameter to read a host value from
    assert "plan" not in C.local_limits.__code__.co_varnames


def test_cap_or_refuse_is_no_serve_on_any_doubt():
    assert C.cap_or_refuse(True, 2 * GIB, 2 * GIB) is None
    assert C.cap_or_refuse(False, 2 * GIB, 2 * GIB) == "cap_not_applied"
    assert C.cap_or_refuse(True, None, 2 * GIB) == "cap_not_readable_or_wrong"
    assert C.cap_or_refuse(True, 3 * GIB, 2 * GIB) == "cap_not_readable_or_wrong"


def test_account_check_runs_at_every_start():
    assert C.account_ok_at_start(False, [False, False]) is None
    assert C.account_ok_at_start(True, [False]) == "model_account_admin"
    assert C.account_ok_at_start(False, [False, True]) == "model_account_can_write"


def test_orphans_are_the_pids_with_no_live_job():
    assert C.orphans_to_reap({10: "j1", 11: "j2", 12: "j3"}, ["j1", "j3"]) == [11]
    assert C.orphans_to_reap({}, ["j1"]) == []


def test_nothing_in_the_node_calls_these_checks_yet():
    """Flag-off and not wired: no other node module imports the PR 2 checks."""
    root = Path(__file__).resolve().parents[1] / "meshembed_node"
    hits = [p.name for p in root.glob("*.py") if p.name != "serve_win_mac_checks.py"
            and re.search(r"serve_win_mac_checks", p.read_text(encoding="utf-8"))]
    assert hits == []
