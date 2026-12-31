"""WIN-OTA-HELPER-SELF-KILL C1 (design 606489187187): the daemon sweeps pip's llama_cpp stash at its own start."""
import logging
import re
from pathlib import Path

import pytest

from meshembed_node import runtime_stash as RS

pytestmark = pytest.mark.unit


ROOT = Path(__file__).resolve().parents[1]

STASH_NAMES = ["~lama_cpp", "~llama_cpp", "~ama_cpp", "~ma_cpp", "~a_cpp", "~_cpp", "~~lama_cpp",
               "~lama_cpp_python-0.3.1.dist-info", "~-~.=%0-9lama_cpp"]
NOT_STASH = ["llama_cpp", "lama_cpp", "~other", "~llama_cpp_python-x.dist-info", "llama_cpp_python-0.3.1.dist-info",
             "~llama_cpp.txt", "numpy"]


def test_pattern_matches_the_powershell_line_exactly():
    src = (ROOT / "install.ps1").read_text(encoding="utf-8")
    m = re.search(r"^\$RuntimeStashPattern = '(.*)'$", src, re.MULTILINE)
    assert m, "RuntimeStashPattern line not found in install.ps1"
    assert m.group(1) == "^" + RS.RUNTIME_STASH_PATTERN + "$"


@pytest.mark.parametrize("name", STASH_NAMES)
def test_stash_names_match(name):
    assert RS._STASH_RE.fullmatch(name), name


@pytest.mark.parametrize("name", NOT_STASH)
def test_other_names_do_not_match(name):
    assert not RS._STASH_RE.fullmatch(name), name


def test_sweep_removes_only_stash_dirs(tmp_path):
    site = tmp_path / "site-packages"
    site.mkdir()
    (site / "~lama_cpp").mkdir()
    (site / "~lama_cpp" / "ggml.dll").write_bytes(b"x")
    (site / "~lama_cpp_python-0.3.1.dist-info").mkdir()
    (site / "llama_cpp").mkdir()                       # the live package: kept
    (site / "~other").mkdir()                          # not pip's stash: kept
    (site / "~llama_cpp.txt").write_text("f")          # a file, not a directory: kept

    removed = RS.sweep_runtime_stash(str(site))

    assert removed == ["~lama_cpp", "~lama_cpp_python-0.3.1.dist-info"]
    assert sorted(p.name for p in site.iterdir()) == ["llama_cpp", "~llama_cpp.txt", "~other"]


def test_sweep_is_idempotent(tmp_path):
    site = tmp_path / "sp"
    site.mkdir()
    (site / "~lama_cpp").mkdir()
    assert RS.sweep_runtime_stash(str(site)) == ["~lama_cpp"]
    assert RS.sweep_runtime_stash(str(site)) == []     # the relaunch child runs it again: nothing left, no error


def test_a_symlink_named_like_a_stash_is_never_followed(tmp_path):
    site = tmp_path / "sp"
    site.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_text("must survive")
    try:
        (site / "~lama_cpp").symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"cannot create a symlink here: {exc}")

    assert RS.sweep_runtime_stash(str(site)) == []
    assert (outside / "keep.txt").read_text() == "must survive"
    assert (site / "~lama_cpp").is_symlink()


def test_the_sweep_runs_on_windows_only_in_the_daemon_start():
    src = (ROOT / "meshembed_node" / "__main__.py").read_text(encoding="utf-8")
    body = src[src.index("def _start_daemon"):src.index("def _cmd_run")]
    assert 'if os.name == "nt":' in body
    assert body.index('if os.name == "nt":') < body.index("sweep_runtime_stash()")


def test_missing_site_is_a_no_op(tmp_path):
    assert RS.sweep_runtime_stash(str(tmp_path / "nope")) == []


def test_locked_stash_is_logged_and_left(tmp_path, monkeypatch, caplog):
    site = tmp_path / "sp"
    site.mkdir()
    (site / "~lama_cpp").mkdir()

    def locked(path, *a, **k):
        raise PermissionError(13, "in use", path)

    monkeypatch.setattr(RS.shutil, "rmtree", locked)
    with caplog.at_level(logging.WARNING, logger=RS.log.name):
        assert RS.sweep_runtime_stash(str(site)) == []
    assert (site / "~lama_cpp").is_dir()
    assert any("still in use" in r.getMessage() for r in caplog.records)


def test_the_daemon_start_sweeps_before_the_worker_is_imported():
    src = (ROOT / "meshembed_node" / "__main__.py").read_text(encoding="utf-8")
    body = src[src.index("def _start_daemon"):src.index("def _cmd_run")]
    sweep = body.index("sweep_runtime_stash()")
    assert body.index('_pause.enforce("start")') < sweep
    # the worker is imported inside _in_process, which runs only after the relaunch decision: the sweep comes before it
    assert sweep < body.index("_relaunch.maybe_relaunch(")
