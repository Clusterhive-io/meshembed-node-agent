import os
"""The folder m at the first stage (auditor MAIN 21:29:41Z): made, then its rights given; when the grant fails the empty folder goes,
so the next try is a whole one and never finds a folder without its rights."""
from types import SimpleNamespace

import pytest

from meshembed_node.win_serve_adapter import WindowsServeAdapter

pytestmark = pytest.mark.unit


def _adapter(tmp_path, grant):
    src = tmp_path / "w.gguf"
    src.write_bytes(b"weights")
    sha = "ab" * 32
    a = WindowsServeAdapter(launcher=object(), node_id="n", owner_yes=lambda: True, rt=tmp_path / "rt", names=("x",),
                            manifest_name="m.sha256", expected_set_sum="0" * 64, model_dir=tmp_path / "m",
                            spec_for_sha=lambda s: SimpleNamespace(sha256=s), ensure=lambda spec: src,
                            cached=lambda spec: src, nonces=None, grant=grant,
                            health_probe=lambda t: True, connector=lambda t: None, is_link=os.path.islink)
    return a, sha


def test_a_failed_grant_takes_the_empty_folder_away_and_the_next_try_is_whole(tmp_path):
    calls = []

    def failing(path):
        calls.append(str(path))
        raise RuntimeError("the rights were not given")
    a, sha = _adapter(tmp_path, failing)
    assert a.stage(sha) is False
    assert not (tmp_path / "m").exists()                         # the empty folder without its rights is gone
    assert len(calls) == 1
    granted = []
    a._grant = lambda path: granted.append(str(path))            # the next try: the folder is made again and granted
    assert a.stage(sha) is True
    assert (tmp_path / "m").is_dir() and granted == [str(tmp_path / "m")]


def test_a_granted_folder_stays(tmp_path):
    a, sha = _adapter(tmp_path, lambda path: None)
    assert a.stage(sha) is True
    assert (tmp_path / "m").is_dir()
