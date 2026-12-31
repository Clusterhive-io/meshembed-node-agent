import os
"""Deletion, on Linux (auditor MAIN 21:38:44Z, three cases with asserts; their script stage_foreign_files_cases.py):
(1) prune and the leftover clearing take only OUR names (a 64-hex sum, whole names); a person's own model and download stay;
(2) with rt a link to a person's folder, the laying refuses before anything moves; the folder's files stay;
(3) the first stage with no m works, and a stage after it does not touch a person's file."""
import hashlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from meshembed_node import win_serve_stage as WSS
from meshembed_node.win_serve_adapter import WindowsServeAdapter

pytestmark = pytest.mark.unit

OLD = "cd" * 32
NEW = "ab" * 32


def _adapter(base: Path, src: Path, sha: str):
    return WindowsServeAdapter(launcher=object(), node_id="n", owner_yes=lambda: True, rt=base / "rt" / "798580d8",
                               names=("x",), manifest_name="798580d8.sha256", expected_set_sum="0" * 64,
                               model_dir=base / "m", spec_for_sha=lambda s: SimpleNamespace(sha256=s) if s == sha else None,
                               ensure=lambda spec: src, cached=lambda spec: src, nonces=None,
                               health_probe=lambda t: True, connector=lambda t: None, is_link=os.path.islink)


def test_a_person_own_model_and_download_stay_and_only_our_names_go(tmp_path):
    base = tmp_path / "serve"
    m = base / "m"
    m.mkdir(parents=True)
    (m / "my-model.gguf").write_bytes(b"a person's own model")
    (m / "download.gguf.part").write_bytes(b"a person's half download")
    (m / f"{OLD}.gguf").write_bytes(b"our old model")
    (m / f"{OLD}.gguf.part").write_bytes(b"our leftover part")
    (m / f"{OLD}.gguf.link-123").write_bytes(b"our leftover link")
    src = tmp_path / "w.gguf"
    src.write_bytes(b"weights")
    a = _adapter(base, src, NEW)
    assert a.stage(NEW) is True
    assert (m / "my-model.gguf").read_bytes() == b"a person's own model"
    assert (m / "download.gguf.part").read_bytes() == b"a person's half download"
    assert not (m / f"{OLD}.gguf").exists()                       # our old model goes when the new one is in
    assert not (m / f"{OLD}.gguf.part").exists()                  # our leftovers go
    assert not (m / f"{OLD}.gguf.link-123").exists()
    assert (m / f"{NEW}.gguf").is_file()


def test_a_linked_rt_refuses_the_laying_before_anything_moves(tmp_path):
    base = tmp_path / "serve"
    base.mkdir()
    people = tmp_path / "llama.cpp"
    people.mkdir()
    (people / "llama-server.exe").write_bytes(b"their program")
    (people / "ggml-rpc-server.exe").write_bytes(b"their other program")
    rt = base / "rt" / "798580d8"
    rt.parent.mkdir(parents=True)
    rt.symlink_to(people, target_is_directory=True)               # rt is a link to a folder that is not ours
    with pytest.raises(WSS.SetRefused) as ex:
        WSS.lay_set(tmp_path / "missing-archive.tar.gz", rt, "0" * 64, ("llama-server.exe", "ggml-rpc-server.exe"),
                    "798580d8.sha256")
    assert str(ex.value) == "set_way_is_link"
    assert (people / "llama-server.exe").read_bytes() == b"their program"
    assert (people / "ggml-rpc-server.exe").read_bytes() == b"their other program"


def test_the_first_stage_with_no_m_works_and_a_later_one_keeps_a_person_file(tmp_path):
    base = tmp_path / "serve"
    base.mkdir()
    src = tmp_path / "w.gguf"
    src.write_bytes(b"weights")
    a = _adapter(base, src, NEW)
    assert a.stage(NEW) is True                                   # m was not there: made, granted (no grant here), staged
    (base / "m" / "my-model.gguf").write_bytes(b"theirs")
    other = "ef" * 32
    b = _adapter(base, src, other)
    assert b.stage(other) is True
    assert (base / "m" / "my-model.gguf").read_bytes() == b"theirs"
    assert (base / "m" / f"{other}.gguf").is_file()
