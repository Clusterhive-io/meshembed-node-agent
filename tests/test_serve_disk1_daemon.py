"""SERVE-DISK-1 daemon side (design f7f0bc4e, auditor 2026-12-02 05:06:59Z): G1 (the staging copy and the cache fetch keep
the disk above the headroom floor, reason `model_not_staged_disk`) and P1 (the staging copy is a transfer buffer: it is
removed once the launcher runs the plan, never while any request/plan still names it, never a file that is not ours).
Plan tests 1, 2, 4 + D-4."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import pytest

from meshembed_node import llm
from meshembed_node import serve_duty as SDY

from test_serve_duty import PINS, World, w  # noqa: F401  (the duty world)
from test_serve_mvp import NOW, _plan

pytestmark = pytest.mark.unit
GB = 1024 ** 3


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _staged(d: Path, data: bytes, age_s: float = 0.0) -> str:
    d.mkdir(parents=True, exist_ok=True)
    sha = _sha(data)
    p = d / f"{sha}.gguf"
    p.write_bytes(data)
    os.chmod(p, 0o600)
    if age_s:
        os.utime(p, (NOW - age_s, NOW - age_s))
    return sha


def _duty(w, tmp_path, **kw):
    sd = tmp_path / "staging"
    sd.mkdir(exist_ok=True)
    return w.duty(staging=sd, **kw), sd


def _tick_prune(d, w, step=60):
    w.t += step                                             # the prune is throttled; each call moves the clock on
    return d._prune_staging()


# --- G1: the staging copy --------------------------------------------------------------------------------------

class _Spec:
    def __init__(self, sha, size_mb=1):
        self.sha256, self.size_mb, self.model_id = sha, size_mb, "m"


def _catalogue(monkeypatch, sha, src: Path):
    monkeypatch.setattr(llm, "load_catalog", lambda include_serve_only=False: {"m": _Spec(sha)})
    monkeypatch.setattr(llm, "ensure_model", lambda spec: src)


def test_g1_a_staging_copy_that_would_cross_the_floor_is_refused_with_the_closed_reason(tmp_path, monkeypatch):
    data = os.urandom(4096)
    sha = _sha(data)
    src = tmp_path / "cache.gguf"
    src.write_bytes(data)
    _catalogue(monkeypatch, sha, src)
    monkeypatch.setattr(llm, "_free_disk_gb", lambda p: llm.DISK_HEADROOM_GB + (4095 / GB))     # one byte short
    staging = tmp_path / "staging"
    assert SDY.stage_from_catalogue(sha, staging=staging) is False
    assert SDY.STAGE_REFUSED[sha] == "disk" and not list(staging.iterdir())    # no copy, no .part


def test_g1_above_the_floor_it_copies_as_today_and_clears_the_refusal(tmp_path, monkeypatch):
    data = os.urandom(4096)
    sha = _sha(data)
    src = tmp_path / "cache.gguf"
    src.write_bytes(data)
    _catalogue(monkeypatch, sha, src)
    SDY.STAGE_REFUSED[sha] = "disk"
    monkeypatch.setattr(llm, "_free_disk_gb", lambda p: llm.DISK_HEADROOM_GB + 1.0)
    staging = tmp_path / "staging"
    assert SDY.stage_from_catalogue(sha, staging=staging) is True
    assert (staging / f"{sha}.gguf").read_bytes() == data and sha not in SDY.STAGE_REFUSED


def test_g1_free_space_unreadable_is_not_a_refusal_as_in_the_warm_pass(tmp_path, monkeypatch):
    data = os.urandom(1024)
    sha = _sha(data)
    src = tmp_path / "cache.gguf"
    src.write_bytes(data)
    _catalogue(monkeypatch, sha, src)
    monkeypatch.setattr(llm, "_free_disk_gb", lambda p: None)
    assert SDY.stage_from_catalogue(sha, staging=tmp_path / "staging") is True


def test_g1_the_reported_reason_is_model_not_staged_disk_only_when_g1_refused(w, tmp_path):
    d, _ = _duty(w, tmp_path)
    pending: list = []
    d.spawn = pending.append
    d.stage = lambda sha: (SDY.STAGE_REFUSED.__setitem__(sha, "disk"), False)[1]
    env = _plan(draft_sha=None)
    d.on_get_job({"pinned_models": PINS, "serve_plans": [env]})
    pending.pop()()
    d.on_get_job({"pinned_models": PINS, "serve_plans": [env]})
    assert d.status()["reason"] == "model_not_staged_disk" == SDY.STAGE_REASON_DISK
    SDY.STAGE_REFUSED.clear()
    d.stage = lambda sha: False                              # an ordinary failure keeps the old code
    d.on_get_job({"pinned_models": PINS, "serve_plans": [env]})
    pending.pop()()
    d.on_get_job({"pinned_models": PINS, "serve_plans": [env]})
    assert d.status()["reason"] == "model_not_staged"


# --- G1: the cache fetch ---------------------------------------------------------------------------------------

def test_g1_ensure_model_refuses_a_fetch_under_the_floor_and_never_touches_the_network(tmp_path, monkeypatch):
    spec = _Spec("a" * 64, size_mb=1000)
    monkeypatch.setattr(llm, "CACHE_DIR", tmp_path / "cache")
    monkeypatch.setattr(llm, "_source_url", lambda s: "https://example.invalid/t.gguf")
    monkeypatch.setattr(llm, "_free_disk_gb", lambda p: llm.DISK_HEADROOM_GB + 0.5)     # 1000 MB would leave < floor
    import requests
    monkeypatch.setattr(requests, "get", lambda *a, **k: (_ for _ in ()).throw(AssertionError("no network")))
    assert llm._download(spec, 5) is None
    assert llm._LAST_FETCH_ERROR["error"] == "disk_floor"
    assert not (tmp_path / "cache").exists()                 # nothing created


# --- P1: the staging prune --------------------------------------------------------------------------------------

def _active(w, d, env):
    """Intake the plan: the world's launcher then 'runs' it (running_plan from the request)."""
    d.on_get_job({"pinned_models": PINS, "serve_plans": [env]})
    return env


def test_p1_once_the_launcher_runs_the_active_plan_its_staging_copy_is_removed(w, tmp_path):
    d, sd = _duty(w, tmp_path)
    sha = _staged(sd, b"M" * 100)
    env = _plan(model_sha=sha, draft_sha=None)
    _active(w, d, env)
    w.req.write_text("")                                     # the launcher consumed the request
    w.running = "sv-1"                                       # running.json names the active plan
    assert _tick_prune(d, w) == [sha] and not (sd / f"{sha}.gguf").exists()
    assert d._staging.get(sha) is None                       # forgotten: a later plan stages it again


def test_p1_not_while_the_launcher_has_not_started_the_plan_yet(w, tmp_path):
    d, sd = _duty(w, tmp_path)
    sha = _staged(sd, b"M" * 100)
    _active(w, d, _plan(model_sha=sha, draft_sha=None))
    w.req.write_text("")
    w.running = None                                         # the start is still in the launcher
    assert _tick_prune(d, w) == [] and (sd / f"{sha}.gguf").exists()


def test_d4_the_outstanding_request_protects_its_shas(w, tmp_path):
    d, sd = _duty(w, tmp_path)
    sha = _staged(sd, b"M" * 100)
    env = _plan(model_sha=sha, draft_sha=None)
    _active(w, d, env)
    w.running = "sv-1"                                       # running, but the request file still names the sha
    assert w.req.read_text() and _tick_prune(d, w) == [] and (sd / f"{sha}.gguf").exists()
    w.req.write_text(json.dumps({"action": "renew", "plan": _plan(plan_id="sv-2", nonce="n-2", model_sha=sha,
                                                                    draft_sha=None)}))
    assert _tick_prune(d, w) == []                           # a queued renewal for the same sha


def test_d4_a_second_verified_plan_for_the_same_sha_protects_it(w, tmp_path):
    d, sd = _duty(w, tmp_path)
    sha = _staged(sd, b"M" * 100)
    e1 = _plan(model_sha=sha, draft_sha=None)
    e2 = _plan(plan_id="sv-2", nonce="n-2", model_sha=sha, draft_sha=None)
    _active(w, d, e1)
    w.req.write_text("")
    w.running = "sv-1"
    d.on_get_job({"pinned_models": PINS, "serve_plans": [e1, e2]})      # a second plan is queued for the same sha
    w.req.write_text("")
    assert _tick_prune(d, w) == [] and (sd / f"{sha}.gguf").exists()
    d.on_get_job({"pinned_models": PINS, "serve_plans": [e1]})          # it went away: now the buffer can go
    assert _tick_prune(d, w) == [sha]


def test_d4_a_copy_being_staged_and_an_unreadable_request_are_never_pruned(w, tmp_path):
    d, sd = _duty(w, tmp_path)
    sha = _staged(sd, b"M" * 100, age_s=7200)
    d._staging[sha] = "busy"
    assert _tick_prune(d, w) == [] and (sd / f"{sha}.gguf").exists()
    d._staging.clear()
    w.req.write_text("{not json")                            # cannot tell what is outstanding: stand down
    assert _tick_prune(d, w) == [] and (sd / f"{sha}.gguf").exists()


def test_p1_with_no_plan_and_no_unit_only_files_older_than_an_hour_go(w, tmp_path):
    d, sd = _duty(w, tmp_path)
    old = _staged(sd, b"o" * 100, age_s=3601 + 60)
    young = _staged(sd, b"y" * 100, age_s=60)
    w.running = None
    assert _tick_prune(d, w) == [old] and (sd / f"{young}.gguf").exists()


def test_p1_a_verified_plan_in_the_last_poll_protects_an_old_staged_file(w, tmp_path):
    d, sd = _duty(w, tmp_path)
    sha = _staged(sd, b"o" * 100, age_s=7200)
    d._plan_shas = {"sv-9": (sha, None)}                     # a plan the last poll verified and that is not active
    w.running = None
    assert _tick_prune(d, w) == [] and (sd / f"{sha}.gguf").exists()


def test_p1_never_unlinks_a_symlink_a_foreign_file_a_wrong_name_or_a_directory(w, tmp_path, monkeypatch):
    d, sd = _duty(w, tmp_path)
    target = tmp_path / "target.bin"
    target.write_bytes(b"precious")
    link_sha = "c" * 64
    (sd / f"{link_sha}.gguf").symlink_to(target)
    (sd / "notasha.gguf").write_bytes(b"x")
    (sd / ".dddd.part").write_bytes(b"x")
    (sd / f"{'e' * 64}.gguf").mkdir()
    foreign = _staged(sd, b"f" * 100, age_s=7200)
    real = os.getuid
    monkeypatch.setattr(SDY.os, "getuid", lambda: real() + 1)          # the file looks foreign-owned
    w.running = None
    assert _tick_prune(d, w) == []
    monkeypatch.setattr(SDY.os, "getuid", real)
    gone = _tick_prune(d, w)
    assert gone == [foreign]                                 # only our own regular file with a valid name
    assert target.read_bytes() == b"precious" and (sd / f"{link_sha}.gguf").is_symlink()
    assert (sd / "notasha.gguf").exists() and (sd / ".dddd.part").exists() and (sd / f"{'e' * 64}.gguf").is_dir()


def test_p1_is_throttled_and_never_raises(w, tmp_path, monkeypatch):
    d, sd = _duty(w, tmp_path)
    sha = _staged(sd, b"o" * 100, age_s=7200)
    w.running = None
    w.t += 60
    assert d._prune_staging() == [sha]
    sha2 = _staged(sd, b"p" * 100, age_s=7200)
    w.t += 1
    assert d._prune_staging() == []                          # within STAGE_PRUNE_EVERY_S
    monkeypatch.setattr(d, "running_plan", lambda: (_ for _ in ()).throw(RuntimeError("boom")))
    w.t += 600
    assert d._prune_staging() == [] and (sd / f"{sha2}.gguf").exists()


def test_p1_does_nothing_unless_the_caller_names_a_staging_directory(w, tmp_path):
    d = w.duty()                                             # the other tests' style: no staging=
    assert d.staging_dir is None and d._prune_staging() == []


def test_p1_the_daemon_names_its_real_staging_dir_to_the_duty():
    src = (Path(__file__).resolve().parents[1] / "meshembed_node" / "worker.py").read_text()
    assert "staging=SDY.STAGING" in src
