"""Junctions (auditor-3 23:18:28Z, 1-3): os.path.islink does not see a junction, so the link test here is a stand-in that marks the
folders named as junctions (the real one is api0.is_link, which reads the reparse mark). Each case: the person's file behind the
junction stays; the start-side refusal is the word; nothing is made, moved or removed."""
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from meshembed_node import win_serve_stage as WSS
from meshembed_node.win_serve_adapter import WindowsServeAdapter

pytestmark = pytest.mark.unit

OLD = "cd" * 32
NEW = "ab" * 32


def _junctions(*marked):
    marks = {str(p) for p in marked}
    return lambda path: str(path) in marks


def _adapter(base, src, sha, link):
    return WindowsServeAdapter(launcher=object(), node_id="n", owner_yes=lambda: True, rt=base / "rt" / "798580d8",
                               names=("x",), manifest_name="798580d8.sha256", expected_set_sum="0" * 64,
                               model_dir=base / "m", spec_for_sha=lambda s: SimpleNamespace(sha256=s) if s == sha else None,
                               ensure=lambda spec: src, cached=lambda spec: src, nonces=None,
                               health_probe=lambda t: True, connector=lambda t: None, is_link=link)


def test_m_as_a_junction_to_a_persons_folder_stops_the_stage_and_the_model_stays(tmp_path):
    base = tmp_path / "serve"
    base.mkdir()
    people = tmp_path / "their-models"
    people.mkdir()
    (people / "keep.gguf").write_bytes(b"theirs")
    (people / f"{OLD}.gguf").write_bytes(b"theirs too: a sum-named file is still theirs behind a junction")
    m = base / "m"
    m.mkdir()                                                    # the folder exists; the junction mark is put on it below
    src = tmp_path / "w.gguf"
    src.write_bytes(b"weights")
    a = _adapter(base, src, NEW, _junctions(m))
    assert a.stage(NEW) is False
    assert (people / "keep.gguf").read_bytes() == b"theirs"
    assert (people / f"{OLD}.gguf").exists()                     # not pruned through the junction


def test_rt_as_a_junction_stops_the_laying_before_any_move(tmp_path):
    base = tmp_path / "serve"
    rt = base / "rt" / "798580d8"
    rt.parent.mkdir(parents=True)
    people = tmp_path / "llama.cpp"
    people.mkdir()
    (people / "llama-server.exe").write_bytes(b"theirs")
    rt.mkdir()
    with pytest.raises(WSS.SetRefused) as ex:
        WSS.lay_set(tmp_path / "missing.tar.gz", rt, "0" * 64, ("llama-server.exe",), "798580d8.sha256",
                    is_link=_junctions(rt))
    assert str(ex.value) == "set_way_is_link"
    assert rt.exists()                                           # not moved aside


def test_the_serve_folder_as_a_junction_stops_the_laying(tmp_path):
    base = tmp_path / "serve"
    rt = base / "rt" / "798580d8"
    rt.parent.mkdir(parents=True)
    with pytest.raises(WSS.SetRefused) as ex:
        WSS.lay_set(tmp_path / "missing.tar.gz", rt, "0" * 64, ("llama-server.exe",), "798580d8.sha256",
                    is_link=_junctions(base))
    assert str(ex.value) == "set_way_is_link"


def test_an_old_set_that_is_a_junction_is_never_put_back_or_removed(tmp_path):
    base = tmp_path / "serve"
    rt_parent = base / "rt"
    rt_parent.mkdir(parents=True)
    people = tmp_path / "theirs"
    people.mkdir()
    (people / "llama-server.exe").write_bytes(b"theirs")
    old = rt_parent / "798580d8.old-1"
    old.symlink_to(people, target_is_directory=True)              # an old set that leads to a person's folder
    assert WSS.clear_leftovers(rt_parent, link=_junctions(old)) == []
    assert WSS._leftovers(rt_parent, "798580d8", link=_junctions(old)) == []
    assert (people / "llama-server.exe").read_bytes() == b"theirs"


def test_a_prune_skips_a_junction_named_like_one_of_ours(tmp_path):
    m = tmp_path / "m"
    m.mkdir()
    people = tmp_path / "theirs"
    people.mkdir()
    (people / "x.gguf").write_bytes(b"theirs")
    link = m / f"{OLD}.gguf"
    link.mkdir()                                                  # a folder with our name, marked as a junction
    (link / "x.gguf").write_bytes(b"theirs in it")
    WSS.prune_other_models(m, keep=f"{NEW}.gguf", link=_junctions(link))
    assert (link / "x.gguf").read_bytes() == b"theirs in it"


def test_a_dangling_link_at_m_is_a_link_not_a_missing_folder(tmp_path):
    # MAIN 23:19:49Z: exists() follows a link and so calls a link to nowhere "not there"; lexists does not
    base = tmp_path / "serve"
    base.mkdir()
    os.symlink(tmp_path / "nowhere", base / "m")                 # m is a link that leads nowhere
    src = tmp_path / "w.gguf"
    src.write_bytes(b"weights")
    a = _adapter(base, src, NEW, lambda p: os.path.islink(p))
    assert a.stage(NEW) is False
    assert os.path.islink(base / "m") and not (tmp_path / "nowhere").exists()   # nothing made behind the link
