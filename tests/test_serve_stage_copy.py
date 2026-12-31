"""The second way to stage the model (part 2, auditor-3 07:41:58Z and 18:11:46Z, piece a): when no hard link can be made
(WinError 17 is the case: another disk), a paced copy under a .part name, renamed into place when whole, only while the free
space stays above the headroom. A name in use raises NotNow and nothing is left. The other .gguf names in m go by name when the
model changes."""
import errno
import hashlib
import os

import pytest

from meshembed_node import serve_duty as SDY
from meshembed_node import win_serve_stage as WSS

pytestmark = pytest.mark.unit


@pytest.fixture
def fast(monkeypatch):
    monkeypatch.setenv("MESHEMBED_STAGE_MBPS", "1000")          # the pace is not what these tests are about
    return monkeypatch


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def test_when_the_link_fails_the_copy_is_made_and_nothing_is_left(fast, tmp_path):
    data = b"model bytes for the copy" * 100
    src = tmp_path / "cache.gguf"
    src.write_bytes(data)
    m = tmp_path / "m"
    m.mkdir()

    def no_link(a, b):
        raise OSError(errno.EXDEV, "cannot move to a different disk drive")
    fast.setattr(SDY.os, "link", no_link)
    dst = WSS.stage_model(src, m, _sha(data))
    assert dst.read_bytes() == data and not os.path.samefile(src, dst)
    assert sorted(p.name for p in m.iterdir()) == [_sha(data) + ".gguf"]     # no .part left


def test_a_copy_without_room_is_refused_and_nothing_is_made(fast, tmp_path, monkeypatch):
    data = b"x" * 5000
    src = tmp_path / "cache.gguf"
    src.write_bytes(data)
    m = tmp_path / "m"
    m.mkdir()

    class Usage:
        free = 10                                              # far under the headroom

    monkeypatch.setattr(SDY.shutil if hasattr(SDY, "shutil") else __import__("shutil"), "disk_usage", lambda p: Usage())
    with pytest.raises(WSS.NoRoom):
        WSS.stage_copy(src, m, _sha(data))
    assert list(m.iterdir()) == []


def test_a_name_in_use_is_not_now_and_the_part_is_removed(fast, tmp_path, monkeypatch):
    data = b"in use" * 50
    src = tmp_path / "cache.gguf"
    src.write_bytes(data)
    m = tmp_path / "m"
    m.mkdir()

    def busy(a, b):
        raise PermissionError("in use")
    monkeypatch.setattr(SDY.os, "replace", busy)
    with pytest.raises(WSS.NotNow):
        WSS.stage_copy(src, m, _sha(data))
    assert list(m.iterdir()) == []


def test_the_other_models_go_by_name_and_the_kept_one_stays(tmp_path):
    m = tmp_path / "m"
    m.mkdir()
    (m / ("a" * 64 + ".gguf")).write_bytes(b"old")
    (m / ("b" * 64 + ".gguf")).write_bytes(b"keep")
    left = WSS.prune_other_models(m, "b" * 64 + ".gguf")
    assert left == [] and sorted(p.name for p in m.iterdir()) == ["b" * 64 + ".gguf"]


def test_a_model_in_use_that_cannot_go_is_counted(tmp_path, monkeypatch):
    m = tmp_path / "m"
    m.mkdir()
    (m / ("a" * 64 + ".gguf")).write_bytes(b"old")

    def refuse(self):
        raise PermissionError("in use")
    monkeypatch.setattr(SDY.Path, "unlink", refuse)
    assert WSS.prune_other_models(m, "z" * 64 + ".gguf") == ["a" * 64 + ".gguf"]


def test_a_same_size_name_is_taken_and_the_second_staging_writes_nothing(fast, tmp_path, monkeypatch):
    """auditor-3 18:14:32Z, 1: a copy under this sum with the same size is taken as it is: no read, no write."""
    data = b"same size model" * 40
    src = tmp_path / "cache.gguf"
    src.write_bytes(data)
    m = tmp_path / "m"
    m.mkdir()
    existing = m / (_sha(data) + ".gguf")
    existing.write_bytes(data)
    calls = []
    monkeypatch.setattr(SDY, "copy_paced", lambda *a, **k: calls.append(a), raising=False)
    def no_link(a, b):
        calls.append("link")
        raise OSError(errno.EXDEV, "other disk")
    monkeypatch.setattr(SDY.os, "link", no_link)
    from meshembed_node import stage_pace as SPACE
    monkeypatch.setattr(SPACE, "copy_paced", lambda *a, **k: calls.append(a))
    assert WSS.stage_model(src, m, _sha(data)) == existing
    assert calls == ["link"]                                # the link is tried first; then the same-size name, nothing copied


def test_a_copy_error_goes_up_as_itself_not_as_in_use(fast, tmp_path, monkeypatch):
    data = b"copy fails" * 30
    src = tmp_path / "cache.gguf"
    src.write_bytes(data)
    m = tmp_path / "m"
    m.mkdir()
    from meshembed_node import stage_pace as SPACE

    def broken(*a, **k):
        raise OSError(errno.ENOSPC, "no space")
    monkeypatch.setattr(SPACE, "copy_paced", broken)
    with pytest.raises(OSError) as ex:
        WSS.stage_copy(src, m, _sha(data))
    assert not isinstance(ex.value, WSS.NotNow) and ex.value.errno == errno.ENOSPC


def test_leftovers_of_a_power_cut_are_cleared_first(fast, tmp_path, monkeypatch):
    data = b"leftovers" * 20
    src = tmp_path / "cache.gguf"
    src.write_bytes(data)
    m = tmp_path / "m"
    m.mkdir()
    (m / (_sha(data) + ".gguf.part")).write_bytes(b"cut")
    (m / (_sha(data) + ".gguf.link-4242")).write_bytes(b"cut")

    def no_link(a, b):
        raise OSError(errno.EXDEV, "other disk")
    monkeypatch.setattr(SDY.os, "link", no_link)
    WSS.stage_model(src, m, _sha(data))
    assert sorted(p.name for p in m.iterdir()) == [_sha(data) + ".gguf"]


def test_a_no_room_is_recorded_for_the_pool_as_disk(fast, tmp_path, monkeypatch):
    data = b"no room" * 20
    src = tmp_path / "cache.gguf"
    src.write_bytes(data)
    m = tmp_path / "m"
    m.mkdir()

    def no_link(a, b):
        raise OSError(errno.EXDEV, "other disk")
    monkeypatch.setattr(SDY.os, "link", no_link)

    class Usage:
        free = 10
    monkeypatch.setattr(__import__("shutil"), "disk_usage", lambda p: Usage())
    with pytest.raises(WSS.NoRoom):
        WSS.stage_model(src, m, _sha(data))
    assert SDY.STAGE_REFUSED.get(_sha(data)) == "disk"
    SDY.STAGE_REFUSED.pop(_sha(data), None)


def test_the_headroom_is_the_agents_own_number(fast, tmp_path, monkeypatch):
    from meshembed_node import llm as LLM
    data = b"headroom" * 20
    src = tmp_path / "cache.gguf"
    src.write_bytes(data)
    m = tmp_path / "m"
    m.mkdir()
    monkeypatch.setattr(LLM, "DISK_HEADROOM_GB", 10 ** 6)        # a headroom no disk meets
    with pytest.raises(WSS.NoRoom):
        WSS.stage_copy(src, m, _sha(data))


def test_a_cache_fetched_again_on_the_same_drive_is_the_same_file_afterwards(fast, tmp_path):
    """auditor-3 18:17:08Z, 1: the link goes first; the old name is replaced by a link to the new file (samefile), not kept."""
    data = b"fetched again" * 20
    m = tmp_path / "m"
    m.mkdir()
    old = tmp_path / "old.gguf"
    old.write_bytes(data)
    WSS.stage_model(old, m, _sha(data))
    old.unlink()
    new = tmp_path / "new.gguf"
    new.write_bytes(data)
    dst = WSS.stage_model(new, m, _sha(data))
    assert os.path.samefile(new, dst)


def test_a_recorded_no_room_is_taken_back_at_the_next_try(fast, tmp_path, monkeypatch):
    data = b"taken back" * 20
    src = tmp_path / "cache.gguf"
    src.write_bytes(data)
    m = tmp_path / "m"
    m.mkdir()
    SDY.STAGE_REFUSED[_sha(data)] = "disk"
    dst = WSS.stage_model(src, m, _sha(data))
    assert dst.is_file() and _sha(data) not in SDY.STAGE_REFUSED
