"""The way to m, before anything is made, linked or pruned (auditor-3 21:37:59Z, 3): a link (a junction, here a symlink) at m or at the
serve folder stops the stage; the foreign models in the folder it leads to stay; a way that cannot be asked stops it too."""
import logging
import os
from types import SimpleNamespace

import pytest

from meshembed_node.win_serve_adapter import WindowsServeAdapter

pytestmark = pytest.mark.unit


def _adapter(base, model_dir, src, is_link=None):
    sha = "ab" * 32
    return WindowsServeAdapter(launcher=object(), node_id="n", owner_yes=lambda: True, rt=base / "rt", names=("x",),
                               manifest_name="m.sha256", expected_set_sum="0" * 64, model_dir=model_dir,
                               spec_for_sha=lambda s: SimpleNamespace(sha256=s), ensure=lambda spec: src,
                               cached=lambda spec: src, nonces=None, health_probe=lambda t: True, connector=lambda t: None,
                               is_link=is_link or os.path.islink), sha


def test_m_as_a_link_to_a_folder_with_foreign_models_is_refused_and_the_models_stay(tmp_path, caplog):
    base = tmp_path / "serve"
    base.mkdir()
    foreign = tmp_path / "people" / "my-models"
    foreign.mkdir(parents=True)
    mine = foreign / "keep.gguf"
    mine.write_bytes(b"a person's own model")
    os.symlink(foreign, base / "m")                              # m is a link to a folder that is not ours
    src = tmp_path / "w.gguf"
    src.write_bytes(b"weights")
    a, sha = _adapter(base, base / "m", src)
    with caplog.at_level(logging.WARNING, logger="meshembed.win_serve_adapter"):
        assert a.stage(sha) is False
    assert mine.read_bytes() == b"a person's own model"          # not pruned, not overwritten
    assert not (foreign / f"{sha}.gguf").exists()                # nothing was linked into it
    assert any("on the way to m" in r.getMessage() for r in caplog.records)


def test_a_link_at_the_serve_folder_stops_the_stage_too(tmp_path):
    real = tmp_path / "elsewhere"
    real.mkdir()
    (real / "keep.gguf").write_bytes(b"theirs")
    base = tmp_path / "serve"
    os.symlink(real, base)                                       # the serve folder itself is a link
    src = tmp_path / "w.gguf"
    src.write_bytes(b"weights")
    a, sha = _adapter(base, base / "m", src)
    assert a.stage(sha) is False
    assert (real / "keep.gguf").read_bytes() == b"theirs"


def test_a_way_that_cannot_be_asked_is_not_clear(tmp_path):
    base = tmp_path / "serve"
    base.mkdir()
    src = tmp_path / "w.gguf"
    src.write_bytes(b"weights")

    def broken(path):
        raise OSError("the question could not be asked")
    a, sha = _adapter(base, base / "m", src, is_link=broken)
    assert a.stage(sha) is False
    assert not (base / "m").exists()                             # nothing made


def test_a_clear_way_stages_as_before(tmp_path):
    base = tmp_path / "serve"
    base.mkdir()
    src = tmp_path / "w.gguf"
    src.write_bytes(b"weights")
    a, sha = _adapter(base, base / "m", src)
    assert a.stage(sha) is True
    assert (base / "m" / f"{sha}.gguf").is_file()
