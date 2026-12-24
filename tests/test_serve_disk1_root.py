"""SERVE-DISK-1 root side (design f7f0bc4e, auditor 2026-12-02 05:06:59Z D-1..D-5): the placement floor (G2) and the
prune of copies the serve launcher itself placed (P2). Plan tests 3, 5, 6, 7, 8 + D-1, D-2, D-3."""
from __future__ import annotations

import hashlib
import inspect
import json
import os
import re
from pathlib import Path

import pytest

from meshembed_node import serve_launch as SL

from test_serve_mvp import NOW, _key, _plan, _request, _stage, host  # noqa: F401  (the launcher fixture)

pytestmark = pytest.mark.unit

GB = 1 << 30
DAY = 24 * 3600


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _placed_file(h, data: bytes, *, used_ago=0, record=True) -> str:
    sha = _sha(data)
    (h["tmp"] / "models" / f"{sha}.gguf").write_bytes(data)
    if record:
        d = SL._load_placed(h["tmp"] / "state") or {}
        d[sha] = {"placed_at": NOW - used_ago, "used_at": NOW - used_ago}
        SL._save_placed(h["tmp"] / "state", d)
    return sha


def _exists(h, sha: str) -> bool:
    return (h["tmp"] / "models" / f"{sha}.gguf").exists()


# --- G2: the placement floor ------------------------------------------------------------------------------------

def test_g2_placement_under_the_floor_is_refused_with_no_part_and_no_copy(host):
    sha = _stage(host, b"x" * 4096)
    src = host["home"] / ".meshembed" / "serve-models"
    with pytest.raises(SL.Refused, match="model_disk_floor"):
        SL.place_model(sha, src, os.getuid(), host["tmp"] / "models", free_bytes=lambda m: 5 * GB + 4095)
    assert list((host["tmp"] / "models").iterdir()) == []              # no dst, no .part


def test_g2_exactly_on_the_floor_places_and_reports_installed(host):
    data = b"y" * 4096
    sha = _stage(host, data)
    src = host["home"] / ".meshembed" / "serve-models"
    seen = []
    dst = SL.place_model(sha, src, os.getuid(), host["tmp"] / "models", free_bytes=lambda m: 5 * GB + 4096,
                         on_installed=seen.append)
    assert dst.read_bytes() == data and seen == [sha]


def test_g2_a_present_copy_is_reused_with_no_free_space_read_and_no_installed_call(host):
    data = b"z" * 4096
    sha = _sha(data)
    (host["tmp"] / "models" / f"{sha}.gguf").write_bytes(data)
    os.chmod(host["tmp"] / "models" / f"{sha}.gguf", 0o644)   # explicit mode: the owner check needs no group or other write bit, whatever the umask
    seen = []

    def boom(m):
        raise AssertionError("free space must not be read for a reuse")
    SL.place_model(sha, host["home"] / ".meshembed" / "serve-models", os.getuid(), host["tmp"] / "models",
                   free_bytes=boom, on_installed=seen.append)
    assert seen == []


def test_g2_the_floor_is_a_root_constant_the_daemon_env_cannot_move(host, monkeypatch):
    monkeypatch.setenv("MESHEMBED_GGUF_DISK_HEADROOM_GB", "0")
    monkeypatch.setenv("MESHEMBED_SERVE_DISK_FLOOR_GB", "0")
    sha = _stage(host, b"x" * 4096)
    with pytest.raises(SL.Refused, match="model_disk_floor"):
        SL.place_model(sha, host["home"] / ".meshembed" / "serve-models", os.getuid(), host["tmp"] / "models",
                       free_bytes=lambda m: 1 * GB)
    assert SL.SERVE_DISK_FLOOR_GB == 5.0
    body = inspect.getsource(SL.place_model)
    assert "environ" not in body and "getenv" not in body              # G2 reads nothing from the environment


def test_d3_the_floor_uses_bavail_not_bfree(host, monkeypatch):
    """bfree is above the floor, bavail below it: a root-reserved block count must not count as free."""
    sha = _stage(host, b"x" * 4096)
    v = type("V", (), {"f_bfree": 50 * GB // 4096, "f_bavail": 1 * GB // 4096, "f_frsize": 4096})()
    monkeypatch.setattr(SL.os, "statvfs", lambda p: v)
    assert SL._free_bytes(host["tmp"]) == 1 * GB
    with pytest.raises(SL.Refused, match="model_disk_floor"):
        SL.place_model(sha, host["home"] / ".meshembed" / "serve-models", os.getuid(), host["tmp"] / "models")


# --- placed.json: the launcher's own record (D-2) ---------------------------------------------------------------

def test_a_start_records_a_copy_it_placed_and_a_reused_copy_never_enters_the_record(host, monkeypatch):
    monkeypatch.setattr(SL, "_free_bytes", lambda m: 100 * GB)
    m, d = b"M" * 4096, b"D" * 4096
    msha = _stage(host, m)
    dsha = _sha(d)
    (host["tmp"] / "models" / f"{dsha}.gguf").write_bytes(d)           # hand-placed earlier: NOT in placed.json
    os.chmod(host["tmp"] / "models" / f"{dsha}.gguf", 0o644)           # explicit mode, whatever the umask
    _, trust = _key()
    t = host["tmp"]
    code = SL.run_once(_request(host, {"action": "start", "plan": _plan(model_sha=msha, draft_sha=dsha)}), "meshembed",
                       state=t / "state", now=NOW, etc=t / "etc", models=t / "models", units=t / "units",
                       systemctl=host["systemctl"], nid="node-a", trusted=trust, gid_of=lambda n: os.getgid(),
                       settings={"threads": 4, "repack_flag": "--no-repack", "memory_max_mb": 6000,
                                 "cpu_quota_pct": 400}, limits_reconcile=lambda: "applied")
    assert code.startswith("started:")
    rec = json.loads((t / "state" / "placed.json").read_text())
    assert set(rec) == {msha} and rec[msha] == {"placed_at": NOW, "used_at": NOW}      # D-5 / plan test 7
    assert oct((t / "state" / "placed.json").stat().st_mode & 0o777) == "0o600"


def test_d2_a_corrupt_placed_json_prunes_nothing_and_is_left_exactly_as_it_was(host):
    old = _placed_file(host, b"o" * 100, record=False)
    p = host["tmp"] / "state" / "placed.json"
    p.write_text("{not json", encoding="utf-8")
    assert SL.prune_placed(host["tmp"] / "state", host["tmp"] / "models", NOW, after_s=DAY) == []
    assert _exists(host, old) and p.read_text(encoding="utf-8") == "{not json"
    assert SL.record_placed(host["tmp"] / "state", "a" * 64, NOW) == "placed_record_skipped"
    assert p.read_text(encoding="utf-8") == "{not json"                # never rewritten from a bad read
    p.write_text("[1,2]", encoding="utf-8")                             # valid JSON, wrong shape: same
    assert SL.prune_placed(host["tmp"] / "state", host["tmp"] / "models", NOW, after_s=DAY) == []


def test_d2_a_bad_key_or_entry_is_never_used_to_build_a_name_and_survives_a_rewrite(host):
    good = _placed_file(host, b"g" * 100, used_ago=30 * DAY)
    outside = host["tmp"] / "x.gguf"
    outside.write_bytes(b"keep")
    state = host["tmp"] / "state"
    d = SL._load_placed(state)
    d["../x"] = {"placed_at": 1, "used_at": 1}
    d["A" * 64] = {"placed_at": 1, "used_at": 1}                       # not lowercase hex
    d["b" * 64] = {"placed_at": "x", "used_at": 1}                     # bad entry
    SL._save_placed(state, d)
    gone = SL.prune_placed(state, host["tmp"] / "models", NOW, after_s=7 * DAY)
    assert gone == [good] and outside.read_bytes() == b"keep"
    left = json.loads((state / "placed.json").read_text())
    assert set(left) == {"../x", "A" * 64, "b" * 64}                   # bad ones skipped, not deleted, not dropped


# --- P2: what the prune deletes ---------------------------------------------------------------------------------

def test_p2_a_copy_unused_for_7_days_goes_a_fresher_one_stays(host):
    old = _placed_file(host, b"o" * 100, used_ago=7 * DAY)
    fresh = _placed_file(host, b"f" * 100, used_ago=7 * DAY - 1)
    gone = SL.prune_placed(host["tmp"] / "state", host["tmp"] / "models", NOW, after_s=SL.PRUNE_AFTER_S)
    assert gone == [old] and not _exists(host, old) and _exists(host, fresh)
    assert old not in json.loads((host["tmp"] / "state" / "placed.json").read_text())      # leaves the record


def test_p2_the_running_model_and_draft_and_the_requests_own_shas_are_never_removed(host):
    a = _placed_file(host, b"a" * 100, used_ago=30 * DAY)
    b = _placed_file(host, b"b" * 100, used_ago=30 * DAY)
    c = _placed_file(host, b"c" * 100, used_ago=30 * DAY)
    state = host["tmp"] / "state"
    SL._set_running(state, "sv-1", SL.UNIT, NOW, {"node_id": "n", "model_sha": a, "draft_sha": b, "ctx": 8192, "slots": 2})
    keep = SL._protected(state, [])
    assert keep == {a, b}
    gone = SL.prune_placed(state, host["tmp"] / "models", NOW, after_s=SL.PRUNE_AFTER_S, protect=keep)
    assert gone == [c] and _exists(host, a) and _exists(host, b)


def test_p2_a_running_record_without_its_fields_means_no_prune_at_all(host):
    a = _placed_file(host, b"a" * 100, used_ago=30 * DAY)
    state = host["tmp"] / "state"
    SL._set_running(state, "sv-1", SL.UNIT, NOW)                       # an older record: no fields
    assert SL._protected(state) is None
    assert SL.maybe_prune(state, host["tmp"] / "models", NOW, host["tmp"] / "units", lambda u: False) == []
    assert _exists(host, a)


def test_p2_a_parked_start_protects_its_shas(host):
    a = _placed_file(host, b"a" * 100, used_ago=30 * DAY)
    state = host["tmp"] / "state"
    (state / "pending.json").write_text(json.dumps({"action": "start", "plan": {"model_sha": a, "draft_sha": None}}))
    assert a in SL._protected(state)


def test_plan_test_5_8_a_file_not_in_placed_json_survives_every_prune_path_whatever_its_age(host):
    hand = _placed_file(host, b"H" * 100, record=False)               # hand-placed / a split model
    os.utime(host["tmp"] / "models" / f"{hand}.gguf", (1, 1))
    ours = _placed_file(host, b"O" * 100, used_ago=30 * DAY)
    state, models = host["tmp"] / "state", host["tmp"] / "models"
    assert SL.maybe_prune(state, models, NOW, host["tmp"] / "units", lambda u: False) == [ours]
    assert _exists(host, hand)
    SL._relieve(state, models, NOW, host["tmp"] / "units", lambda u: False, [], 10 ** 15)   # an impossible need
    assert _exists(host, hand)


def test_p2_a_symlink_named_like_a_sha_is_never_followed_or_removed(host):
    target = host["tmp"] / "target.bin"
    target.write_bytes(b"precious")
    sha = "c" * 64
    (host["tmp"] / "models" / f"{sha}.gguf").symlink_to(target)
    state = host["tmp"] / "state"
    SL._save_placed(state, {sha: {"placed_at": 1, "used_at": 1}})
    assert SL.prune_placed(state, host["tmp"] / "models", NOW, after_s=DAY) == []
    assert target.read_bytes() == b"precious" and (host["tmp"] / "models" / f"{sha}.gguf").is_symlink()


def test_p2_a_foreign_owned_or_multi_link_file_is_skipped_and_its_record_kept(host, monkeypatch):
    a = _placed_file(host, b"a" * 100, used_ago=30 * DAY)
    link = host["tmp"] / "other-name"
    os.link(host["tmp"] / "models" / f"{a}.gguf", link)               # a second link: not what we placed
    state = host["tmp"] / "state"
    assert SL.prune_placed(state, host["tmp"] / "models", NOW, after_s=DAY) == []
    assert _exists(host, a) and a in json.loads((state / "placed.json").read_text())
    link.unlink()
    assert SL.prune_placed(state, host["tmp"] / "models", NOW, after_s=DAY, root_uid=os.getuid() + 1) == []


def test_p2_a_recorded_copy_already_gone_just_leaves_the_record(host):
    sha = "d" * 64
    state = host["tmp"] / "state"
    SL._save_placed(state, {sha: {"placed_at": 1, "used_at": 1}})
    assert SL.prune_placed(state, host["tmp"] / "models", NOW, after_s=DAY) == [sha]
    assert json.loads((state / "placed.json").read_text()) == {}


# --- the periodic pass: once an hour, only from run() (D-1) -----------------------------------------------------

def _run_idle(h, now, active=lambda u: False):
    req = h["home"] / ".meshembed" / "serve-request"
    req.write_text(""); os.chmod(req, 0o600)
    t = h["tmp"]
    return SL.run(req, "meshembed", state=t / "state", now=now, etc=t / "etc", models=t / "models", units=t / "units",
                  systemctl=h["systemctl"], nid="node-a", trusted=_key()[1], gid_of=lambda n: os.getgid(),
                  unit_active=active)


def test_d1_the_pass_runs_from_run_at_most_once_an_hour_and_stamps(host):
    a = _placed_file(host, b"a" * 100, used_ago=30 * DAY)
    assert _run_idle(host, NOW) == "no_request"
    assert not _exists(host, a)
    assert (host["tmp"] / "state" / "last-prune").read_text().strip() == str(NOW)
    b = _placed_file(host, b"b" * 100, used_ago=30 * DAY)
    _run_idle(host, NOW + 60)
    assert _exists(host, b)                                            # within the hour: no pass
    _run_idle(host, NOW + 3600)
    assert not _exists(host, b)


def test_d1_the_prune_is_called_from_run_and_the_pressure_helper_only():
    src = inspect.getsource(SL)
    assert len(re.findall(r"\bprune_placed\(", src)) == 3             # its def + maybe_prune + _relieve
    assert len(re.findall(r"\bmaybe_prune\(", src)) == 2              # its def + the one call at the end of run()
    assert len(re.findall(r"\b_relieve\(", src)) == 2                 # its def + the lambda inside run_once
    assert "maybe_prune(" in inspect.getsource(SL.run)
    assert "_relieve(" in inspect.getsource(SL.run_once)
    assert "maybe_prune" not in inspect.getsource(SL.run_once) and "prune_placed" not in inspect.getsource(SL.run_once)
    assert "prune_placed" not in inspect.getsource(SL.main)


def test_p2_no_pass_while_a_serve_split_unit_is_installed_and_active_or_a_serve_unit_is_untracked(host):
    a = _placed_file(host, b"a" * 100, used_ago=30 * DAY)
    (host["tmp"] / "units" / "meshembed-di-serve-coord.service").write_text("")
    _run_idle(host, NOW, active=lambda u: u == "meshembed-di-serve-coord")
    assert _exists(host, a)
    (host["tmp"] / "units" / "meshembed-di-serve-coord.service").unlink()
    _run_idle(host, NOW + 7200, active=lambda u: u == SL.UNIT)         # serve unit active, running.json names no plan
    assert _exists(host, a)
    _run_idle(host, NOW + 14400)
    assert not _exists(host, a)


def test_a_prune_error_never_stops_the_launcher(host, monkeypatch, capsys):
    monkeypatch.setattr(SL, "prune_placed", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    _placed_file(host, b"a" * 100, used_ago=30 * DAY)
    assert _run_idle(host, NOW) == "no_request"
    assert "prune_error RuntimeError" in capsys.readouterr().out


# --- the pressure path (plan test 6) ----------------------------------------------------------------------------

def _start(h, msha, dsha=None, now=NOW):
    t = h["tmp"]
    _, trust = _key()
    return SL.run_once(_request(h, {"action": "start", "plan": _plan(model_sha=msha, draft_sha=dsha)}), "meshembed",
                       state=t / "state", now=now, etc=t / "etc", models=t / "models", units=t / "units",
                       systemctl=h["systemctl"], nid="node-a", trusted=trust, gid_of=lambda n: os.getgid(),
                       unit_active=lambda u: False,
                       settings={"threads": 4, "repack_flag": "--no-repack", "memory_max_mb": 6000,
                                 "cpu_quota_pct": 400}, limits_reconcile=lambda: "applied")


def test_p2_pressure_removes_the_oldest_unused_copy_only_as_far_as_needed_then_the_start_proceeds(host, monkeypatch):
    new = b"N" * 4096
    nsha = _stage(host, new)
    o1 = _placed_file(host, b"1" * 1000, used_ago=3 * DAY)             # oldest
    o2 = _placed_file(host, b"2" * 1000, used_ago=2 * DAY)
    o3 = _placed_file(host, b"3" * 1000, used_ago=1800)                # used 30 min ago: under the 1 h pressure age
    # short by 1500 bytes: removing o1 (1000) is not enough, o1 and o2 together are; o3 is under the pressure age
    base = 5 * GB + 4096 - 1500                                        # needs 1500 more bytes freed
    monkeypatch.setattr(SL, "_free_bytes", lambda m: base + sum(1000 for s in (o1, o2, o3) if not _exists(host, s)))
    assert _start(host, nsha).startswith("started:")
    assert not _exists(host, o1) and not _exists(host, o2) and _exists(host, o3)
    assert _exists(host, nsha) and nsha in json.loads((host["tmp"] / "state" / "placed.json").read_text())


def test_p2_pressure_never_removes_the_running_models_and_a_still_short_disk_refuses(host, monkeypatch):
    nsha = _stage(host, b"N" * 4096)
    run_m = _placed_file(host, b"R" * 1000, used_ago=30 * DAY)
    SL._set_running(host["tmp"] / "state", "sv-0", SL.UNIT_NODRAFT, NOW,
                    {"node_id": "node-a", "model_sha": run_m, "draft_sha": None, "ctx": 8192, "slots": 2})
    monkeypatch.setattr(SL, "_free_bytes", lambda m: 5 * GB)           # short and nothing removable
    assert _start(host, nsha) == "refused:model_disk_floor"
    assert _exists(host, run_m) and not _exists(host, nsha)
    assert not any(f.name.endswith(".part") for f in (host["tmp"] / "models").iterdir())


def test_p2_pressure_spares_the_requests_own_draft(host, monkeypatch):
    msha = _stage(host, b"M" * 4096)
    dsha = _placed_file(host, b"D" * 1000, used_ago=30 * DAY)          # the plan's draft, placed earlier
    monkeypatch.setattr(SL, "_free_bytes", lambda m: 5 * GB)
    assert _start(host, msha, dsha) == "refused:model_disk_floor"
    assert _exists(host, dsha)


def test_plan_test_8_pressure_with_a_hand_placed_split_model_present_leaves_it(host, monkeypatch):
    nsha = _stage(host, b"N" * 4096)
    hand = _placed_file(host, b"H" * 5000, record=False)
    monkeypatch.setattr(SL, "_free_bytes", lambda m: 5 * GB)
    assert _start(host, nsha) == "refused:model_disk_floor"
    assert _exists(host, hand)
