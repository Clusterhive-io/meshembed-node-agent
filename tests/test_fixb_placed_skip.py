"""0.3.91 FIX B (FIX_PROPOSAL_STAGING_RESTART_REV2 option B; design change accepted by the auditors 20:08:19Z):
a restart with a placed copy that the daemon's persisted serve record hash-verified copies NOTHING. The record is a GATE for
skipping the staging copy, not an integrity proof: the unit's ExecStartPre G2 re-hashes the placed model at every start.

Tests: the four Rev 2 B tests, the inode-change test, the boundary test (a gate, not a hash), and the race sequence from
auditor-3 (20:07:54Z): placed file with no record -> copy as today -> record written -> no copy on the next start."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import pytest

from meshembed_node import llm
from meshembed_node import serve_duty as SDY

pytestmark = pytest.mark.unit


class _Spec:
    def __init__(self, sha: str):
        self.sha256 = sha
        self.model_id = "m"
        self.size_mb = 1
        self.serve_only = True


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@pytest.fixture
def world(tmp_path, monkeypatch):
    """A catalogue entry, a cache source that must NOT be read when the placed copy is verified, a placed dir, a state file."""
    data = os.urandom(4096)
    sha = _sha(data)
    src = tmp_path / "cache.gguf"
    src.write_bytes(data)
    models = tmp_path / "models"
    models.mkdir()
    state = tmp_path / "serve-file-verified.json"
    monkeypatch.setattr(llm, "load_catalog", lambda include_serve_only=False: {"m": _Spec(sha)})
    monkeypatch.setattr(llm, "ensure_model", lambda spec: src)
    monkeypatch.setattr(llm, "_free_disk_gb", lambda p: 1000.0)
    monkeypatch.setattr(llm, "SERVE_MODELS_DIR", models)
    monkeypatch.setattr(llm, "_serve_state_path", lambda: state)
    monkeypatch.setattr(llm, "PLACED_OWNER_UID", os.getuid())       # the test user owns the fake placed file
    SDY.STAGE_REFUSED.pop(sha, None)
    return {"data": data, "sha": sha, "src": src, "models": models, "state": state, "staging": tmp_path / "staging"}


def _place(w, data=None):
    p = w["models"] / f"{w['sha']}.gguf"
    p.write_bytes(w["data"] if data is None else data)
    return p


def _record(w, p, ok=True, **over):
    st = p.lstat()
    rec = {"size": st.st_size, "mtime_ns": st.st_mtime_ns, "ino": st.st_ino, "ok": ok}
    rec.update(over)
    w["state"].write_text(json.dumps({w["sha"]: rec}))


def _no_catalogue_read(monkeypatch):
    def boom(spec):
        raise AssertionError("the catalogue cache was read: a copy path ran")
    monkeypatch.setattr(llm, "ensure_model", boom)


def test_b1_verified_placed_copy_skips_the_copy_and_writes_nothing(world, monkeypatch):
    p = _place(world)
    _record(world, p)
    _no_catalogue_read(monkeypatch)
    assert SDY.stage_from_catalogue(world["sha"], staging=world["staging"]) is True
    assert not world["staging"].exists() or not list(world["staging"].iterdir())


def test_b2_wrong_recorded_size_is_not_protected_and_copies_as_today(world, monkeypatch):
    p = _place(world)
    _record(world, p, size=p.lstat().st_size + 1)
    assert llm.placed_record_ok(world["sha"]) is False
    assert SDY.stage_from_catalogue(world["sha"], staging=world["staging"]) is True
    assert (world["staging"] / f"{world['sha']}.gguf").read_bytes() == world["data"]


def test_b3_symlink_placed_is_not_protected_and_copies_as_today(world, monkeypatch):
    real = world["models"] / "real.gguf"
    real.write_bytes(world["data"])
    link = world["models"] / f"{world['sha']}.gguf"
    link.symlink_to(real)
    _record(world, real)                       # a record for the target must not protect a symlink
    assert llm.placed_record_ok(world["sha"]) is False
    assert SDY.stage_from_catalogue(world["sha"], staging=world["staging"]) is True


def test_b4_no_placed_copy_copies_negative_control(world, monkeypatch):
    assert llm.placed_record_ok(world["sha"]) is False
    assert SDY.stage_from_catalogue(world["sha"], staging=world["staging"]) is True
    assert (world["staging"] / f"{world['sha']}.gguf").read_bytes() == world["data"]


def test_b5_replaced_file_with_a_new_inode_copies(world, monkeypatch):
    p = _place(world)
    _record(world, p)
    replacement = world["models"] / "new.tmp"
    replacement.write_bytes(world["data"])
    os.replace(replacement, p)                 # same bytes, new inode: the record no longer describes this file
    assert llm.placed_record_ok(world["sha"]) is False
    assert SDY.stage_from_catalogue(world["sha"], staging=world["staging"]) is True


def test_b6_record_ok_false_copies(world, monkeypatch):
    p = _place(world)
    _record(world, p, ok=False)
    assert SDY.stage_from_catalogue(world["sha"], staging=world["staging"]) is True
    assert (world["staging"] / f"{world['sha']}.gguf").exists()


def test_b7_boundary_the_record_is_a_gate_not_an_integrity_check(world, monkeypatch):
    """A record that says ok while the bytes are wrong still passes THIS gate: integrity is the unit's ExecStartPre G2
    re-hash, which this change does not touch. The test pins that boundary so nobody reads the gate as a hash."""
    bad = os.urandom(4096)
    p = _place(world, data=bad)
    _record(world, p)
    assert llm.placed_record_ok(world["sha"]) is True
    assert _sha(bad) != world["sha"]


def test_b8_race_sequence_no_record_then_record_then_no_copy(world, monkeypatch):
    """auditor-3 20:07:54Z: placed file with no record -> copy as today -> record written -> no copy on the next start."""
    p = _place(world)
    assert SDY.stage_from_catalogue(world["sha"], staging=world["staging"]) is True    # 1: no record, copies
    assert (world["staging"] / f"{world['sha']}.gguf").exists()
    _record(world, p)                                                                  # 2: the verify wrote the record
    (world["staging"] / f"{world['sha']}.gguf").unlink()                              # the staging copy is gone (pruned)
    _no_catalogue_read(monkeypatch)
    assert SDY.stage_from_catalogue(world["sha"], staging=world["staging"]) is True   # 3: no copy this time
    assert not (world["staging"] / f"{world['sha']}.gguf").exists()


# --- intake level (auditor 21:38:43Z): the daemon's "done" map is what stops a second stage call, so the tests drive
# ServeDuty._stage_state, not the function alone. A duty is built with only the attributes _stage_state reads.

from meshembed_node import serve_duty as _SDY_mod


def _duty(world, monkeypatch):
    d = _SDY_mod.ServeDuty.__new__(_SDY_mod.ServeDuty)
    import threading
    d._staging = {}
    d._placed_done = set()
    d._lock = threading.RLock()
    d.staging_dir = world["staging"]
    d.spawn = lambda fn: fn()                      # the background copy runs now, on this thread
    calls = []

    def stage(sha):
        calls.append(sha)
        return _SDY_mod.stage_from_catalogue(sha, staging=world["staging"])
    d.stage = stage
    d.stage_calls = calls
    return d


def _settle(d, sha):
    """One intake starts or re-checks the stage; a second returns the settled state."""
    d._stage_state([sha])
    return d._stage_state([sha])


def test_r1_placed_skip_then_placed_removed_then_the_next_intake_copies(world, monkeypatch):
    p = _place(world)
    _record(world, p)
    d = _duty(world, monkeypatch)
    assert _settle(d, world["sha"]) == "done"
    assert d.stage_calls == [world["sha"]] and not (world["staging"] / f"{world['sha']}.gguf").exists()   # skip, no copy
    p.unlink()                                       # the launcher's prune_placed or relieve() removed the placed copy
    assert d._stage_state([world["sha"]]) == "busy"  # the next intake drops "done" and stages
    assert d.stage_calls == [world["sha"], world["sha"]]
    assert (world["staging"] / f"{world['sha']}.gguf").read_bytes() == world["data"]
    assert d._stage_state([world["sha"]]) == "done"  # then it settles, one copy in total after the removal


def test_r2_placed_inode_changed_then_the_next_intake_copies(world, monkeypatch):
    p = _place(world)
    _record(world, p)
    d = _duty(world, monkeypatch)
    assert _settle(d, world["sha"]) == "done"
    repl = world["models"] / "new.tmp"
    repl.write_bytes(world["data"])
    os.replace(repl, p)                              # same bytes, new inode: the record no longer describes it
    assert d._stage_state([world["sha"]]) == "busy"
    assert d.stage_calls == [world["sha"], world["sha"]]
    assert _settle(d, world["sha"]) == "done"


def test_r3_a_staged_sha_short_circuits_as_today_with_no_placed_check(world, monkeypatch):
    """A sha with a staging file is 'done' with no placed check (the normal path is unchanged)."""
    (world["staging"]).mkdir(parents=True, exist_ok=True)
    (world["staging"] / f"{world['sha']}.gguf").write_bytes(world["data"])
    checked = []
    monkeypatch.setattr(llm, "placed_record_ok", lambda sha, *a, **k: checked.append(sha) or False)
    d = _duty(world, monkeypatch)
    d._staging[world["sha"]] = "done"
    assert d._stage_state([world["sha"]]) == "done"
    assert d.stage_calls == [] and checked == []


def test_r4_one_refusal_then_the_next_intake_stages_once_no_loop(world, monkeypatch):
    """auditor-3 R3: after a model_not_staged-style miss the next intake stages (no refusal loop)."""
    d = _duty(world, monkeypatch)
    assert _settle(d, world["sha"]) == "done"        # first intake stages (no placed copy: a real copy)
    assert len(d.stage_calls) == 1
    assert d._stage_state([world["sha"]]) == "done"  # staged file present: no further stage call
    assert len(d.stage_calls) == 1
