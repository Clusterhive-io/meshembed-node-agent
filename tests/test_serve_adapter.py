import os
"""The Windows adapter object (piece b1, updated for b2's cure): owner_yes; present; stage loads through ensure (ensure_model's
stand-in here) when the cache is empty, any error is False with its kind logged; staged(sha) is the duty's per-intake answer.
Real files and a real hard link on this machine."""
import hashlib
import logging
from pathlib import Path
from types import SimpleNamespace

import pytest

from meshembed_node import win_serve_stage as WSS
from meshembed_node.win_serve_adapter import WindowsServeAdapter
from meshembed_node.win_serve_platform import WinServePlatform

pytestmark = pytest.mark.unit

NAMES = ("llama-server.exe", "ggml-rpc-server.exe", "SYMLINKS.txt")
MANIFEST = "798580d8.sha256"
SHA = "ab" * 32
OLD = "cd" * 32


def _adapter(tmp: Path, *, owner=lambda: True, ensure=None, cache_file=None, sha=SHA, catalogue=True):
    base = tmp / "serve"
    rt = base / "rt" / "798580d8"
    m = base / "m"
    for d in (rt.parent, m):
        d.mkdir(parents=True, exist_ok=True)
    spec = SimpleNamespace(sha256=sha, file="model.gguf") if catalogue else None
    if ensure is None:
        ensure = lambda s: None
    cached = (lambda s: cache_file) if cache_file is not None else (lambda s: None)
    a = WindowsServeAdapter(launcher=object(), node_id="node-1", owner_yes=owner, rt=rt, names=NAMES,
                            manifest_name=MANIFEST, expected_set_sum=hashlib.sha256(b"manifest").hexdigest(),
                            model_dir=m, spec_for_sha=lambda s: spec if s == sha else None, ensure=ensure, cached=cached,
                            nonces=_nonces(base), health_probe=lambda t: True, connector=lambda t: None, is_link=os.path.islink)
    return a, base, rt, m


def _nonces(base: Path):
    from meshembed_node.split_plan_verify import NonceStore
    from meshembed_node.win_serve_platform import ReadOnlyNonces
    return ReadOnlyNonces(NonceStore(base / "state" / "serve-plan-nonces.json"))


def _lay(rt: Path, base: Path):
    rt.mkdir(parents=True)
    for n in NAMES:
        (rt / n).write_bytes(b"x " + n.encode())
    (base / "rt" / f"{rt.name}.sha256").write_bytes(b"manifest")


def _loader(tmp: Path, data=b"weights"):
    """ensure_model's stand-in: writes the verified file in the cache and gives its path (the cache was empty)."""
    path = tmp / "cache" / "model.gguf"
    calls = []

    def ensure(spec):
        calls.append(spec)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path
    return ensure, calls, path


def test_owner_yes_is_true_only_for_true(tmp_path):
    for value, expect in ((True, True), (False, False), (None, False), ("yes", False), (1, False)):
        a, *_ = _adapter(tmp_path, owner=lambda v=value: v)
        assert a.owner_yes() is expect, value


def test_present_is_false_until_the_set_is_laid_whole(tmp_path):
    a, base, rt, m = _adapter(tmp_path)
    assert a.present() is False
    _lay(rt, base)
    assert a.present() is True
    (base / "rt" / f"{rt.name}.sha256").unlink()
    assert a.present() is False


def test_an_empty_cache_is_loaded_through_ensure_and_then_staged(tmp_path):
    ensure, calls, path = _loader(tmp_path)
    a, base, rt, m = _adapter(tmp_path, ensure=ensure)
    assert not path.exists()                                   # the cache is empty: nothing there yet
    assert a.stage(SHA) is True
    assert len(calls) == 1
    assert (m / f"{SHA}.gguf").read_bytes() == b"weights"


def test_a_model_not_in_the_catalogue_is_false_and_nothing_is_loaded(tmp_path):
    ensure, calls, _ = _loader(tmp_path)
    a, *_ = _adapter(tmp_path, ensure=ensure, catalogue=False)
    assert a.stage(SHA) is False
    assert calls == []


def test_ensure_that_gives_no_path_is_false(tmp_path):
    a, *_ = _adapter(tmp_path, ensure=lambda s: None)
    assert a.stage(SHA) is False


def test_an_error_while_loading_is_false_with_its_kind_in_the_log(tmp_path, caplog):
    def bad(spec):
        raise ValueError("the source is a link")
    a, *_ = _adapter(tmp_path, ensure=bad)
    with caplog.at_level(logging.WARNING, logger="meshembed.win_serve_adapter"):
        assert a.stage(SHA) is False
    assert any("ValueError" in r.getMessage() for r in caplog.records)


def test_a_new_model_prunes_the_other_models_by_name(tmp_path):
    ensure, _calls, _path = _loader(tmp_path, b"new weights")
    a, base, rt, m = _adapter(tmp_path, ensure=ensure)
    (m / f"{OLD}.gguf").write_bytes(b"old weights")
    assert a.stage(SHA) is True
    assert not (m / f"{OLD}.gguf").exists()
    assert (m / f"{SHA}.gguf").is_file()


def test_a_refused_stage_is_false_and_the_pool_is_told_by_stage_model(tmp_path, monkeypatch):
    ensure, _calls, _path = _loader(tmp_path)
    a, *_ = _adapter(tmp_path, ensure=ensure)

    def no_room(src, dst, sha):
        raise WSS.NoRoom("disk")
    monkeypatch.setattr(WSS, "stage_model", no_room)
    assert a.stage(SHA) is False


def test_staged_is_true_only_while_the_name_is_in_m_with_the_cache_size(tmp_path):
    ensure, _calls, path = _loader(tmp_path)
    a, base, rt, m = _adapter(tmp_path, ensure=ensure, cache_file=None)
    a._cached = lambda spec: path
    assert a.stage(SHA) is True
    assert a.staged(SHA) is True
    (m / f"{SHA}.gguf").unlink()                              # a hand or a prune took the name out
    assert a.staged(SHA) is False
    (m / f"{SHA}.gguf").write_bytes(b"short")                  # a wrong size is not staged
    assert a.staged(SHA) is False


def test_the_kit_has_the_platform_the_stage_and_the_staged_answer(tmp_path):
    a, *_ = _adapter(tmp_path)
    kit = a.serve_kit()
    assert isinstance(kit["platform"], WinServePlatform)
    assert kit["stage"] == a.stage
    assert kit["staged"] == a.staged


def test_the_light_cache_check_never_reads_hashes_or_waits(tmp_path, monkeypatch):
    # auditor-3 20:13:18Z, 2: the check the duty asks at every intake looks at the name and the size only. Each of the expensive
    # calls is a stand-in that raises: if any of them runs, the test fails.
    from meshembed_node import llm, model_blocks, read_cap
    from meshembed_node.win_serve_adapter import cache_file_light

    def boom(*a, **k):
        raise AssertionError("an expensive read ran at an intake")
    monkeypatch.setattr(llm, "_sha256_file", boom)
    monkeypatch.setattr(llm, "_verified_path", boom)
    monkeypatch.setattr(model_blocks, "verify_file", boom)
    monkeypatch.setattr(read_cap, "wait_until_idle", boom)
    monkeypatch.setattr(llm, "CACHE_DIR", tmp_path / "gguf")
    (tmp_path / "gguf").mkdir()
    spec = SimpleNamespace(sha256=SHA, file="model.gguf", model_id="meshembed/x")
    (tmp_path / "gguf" / "model.gguf").write_bytes(b"x" * 1000)     # a file whose record would not fit: never looked into
    a, base, rt, m = _adapter(tmp_path, cache_file=None)
    a._cached = cache_file_light
    a._spec_for_sha = lambda sha: spec if sha == SHA else None
    (m / f"{SHA}.gguf").write_bytes(b"x" * 1000)
    assert a.staged(SHA) is True                                    # the size is compared; nothing is read
    (m / f"{SHA}.gguf").write_bytes(b"short")
    assert a.staged(SHA) is False
    assert cache_file_light(SimpleNamespace(sha256=SHA, file="missing.gguf")) is None
