"""0.3.91 WARNING on the placed-skip path (auditor MAIN 00:11:59Z): one `serve_duty.stage_skipped_placed` line per skip, and
none for a staged copy or a catalogue copy. Placed-skip mechanics are in tests/test_fixb_placed_skip.py."""
from __future__ import annotations

import hashlib
import json
import logging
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
    monkeypatch.setattr(llm, "PLACED_OWNER_UID", os.getuid())
    SDY.STAGE_REFUSED.pop(sha, None)
    return {"data": data, "sha": sha, "models": models, "state": state, "staging": tmp_path / "staging"}


def _placed_and_recorded(w):
    p = w["models"] / f"{w['sha']}.gguf"
    p.write_bytes(w["data"])
    st = p.lstat()
    w["state"].write_text(json.dumps({w["sha"]: {"size": st.st_size, "mtime_ns": st.st_mtime_ns, "ino": st.st_ino, "ok": True}}))



def _skip_lines(caplog):
    return [r for r in caplog.records if r.getMessage().startswith("serve_duty.stage_skipped_placed")]


def test_a_placed_skip_logs_exactly_one_line_with_the_short_sha(world, monkeypatch, caplog):
    _placed_and_recorded(world)
    with caplog.at_level(logging.WARNING, logger="meshembed.serve_duty"):
        assert SDY.stage_from_catalogue(world["sha"], staging=world["staging"]) is True
    lines = _skip_lines(caplog)
    assert len(lines) == 1
    assert lines[0].getMessage() == f"serve_duty.stage_skipped_placed sha={world['sha'][:12]}"


def test_b_a_copy_logs_no_skip_line(world, monkeypatch, caplog):
    with caplog.at_level(logging.WARNING, logger="meshembed.serve_duty"):
        assert SDY.stage_from_catalogue(world["sha"], staging=world["staging"]) is True
    assert _skip_lines(caplog) == []


def test_c_one_line_per_skip_not_per_intake(world, monkeypatch, caplog):
    """The intake re-check does not call stage again for a staged sha, so the line is per stage call, not per poll."""
    _placed_and_recorded(world)
    with caplog.at_level(logging.WARNING, logger="meshembed.serve_duty"):
        SDY.stage_from_catalogue(world["sha"], staging=world["staging"])
        SDY.stage_from_catalogue(world["sha"], staging=world["staging"])
    assert len(_skip_lines(caplog)) == 2
