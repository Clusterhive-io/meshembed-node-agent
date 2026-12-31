"""Laying the program set at the owner's yes (auditor MAIN 18:14:52Z, auditor-3 18:15:23Z): unpacked into a new folder beside rt;
the MANIFEST's own sum is the constant; each file against its MANIFEST line; the folder put in place by one rename; an old set
replaced; anything wrong leaves rt as it was and the new folder gone."""
import hashlib
import io
import os
import tarfile
from pathlib import Path

import pytest

from meshembed_node import serve_duty as SDY
from meshembed_node import win_serve_stage as WSS

pytestmark = pytest.mark.unit

NAMES = ("llama-server.exe", "ggml-rpc-server.exe", "SYMLINKS.txt")
MANIFEST = "798580d8.sha256"


def _archive(path: Path, files: dict, manifest_bytes: bytes):
    with tarfile.open(path, "w:gz") as tf:
        for name, data in list(files.items()) + [(MANIFEST, manifest_bytes)]:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))


def _set(tmp: Path, tamper: bool = False):
    files = {n: (b"bytes of " + n.encode()) for n in NAMES}
    lines = "".join(f"{hashlib.sha256(files[n]).hexdigest()}  ./{n}\n" for n in NAMES)
    manifest = lines.encode()
    if tamper:
        files["llama-server.exe"] = b"changed after the listing"
    packed = tmp / "set.tar.gz"
    _archive(packed, files, manifest)
    return packed, hashlib.sha256(manifest).hexdigest()


def _lay(packed, rt, expected):
    return WSS.lay_set(packed, rt, expected, NAMES, MANIFEST)


def test_a_good_set_is_laid_and_the_manifest_goes_beside_rt(tmp_path):
    packed, expected = _set(tmp_path)
    base = tmp_path / "rt"
    base.mkdir()
    rt = base / "798580d8"
    assert _lay(packed, rt, expected) == "laid"
    assert sorted(p.name for p in rt.iterdir()) == sorted(NAMES)
    assert (base / "798580d8.sha256").is_file()
    assert not [p for p in base.iterdir() if ".new-" in p.name]


def test_a_wrong_expected_sum_refuses_and_rt_is_untouched(tmp_path):
    packed, _ = _set(tmp_path)
    base = tmp_path / "rt"
    base.mkdir()
    rt = base / "798580d8"
    with pytest.raises(WSS.SetRefused) as ex:
        _lay(packed, rt, "0" * 64)
    assert str(ex.value) == "set_manifest_sum_wrong"
    assert not rt.exists() and not [p for p in base.iterdir() if ".new-" in p.name]


def test_a_changed_file_refuses(tmp_path):
    packed, expected = _set(tmp_path, tamper=True)
    base = tmp_path / "rt"
    base.mkdir()
    with pytest.raises(WSS.SetRefused) as ex:
        _lay(packed, base / "798580d8", expected)
    assert str(ex.value) == "set_file_sum_wrong"
    assert not (base / "798580d8").exists()


def test_a_name_outside_the_set_refuses(tmp_path):
    files = {n: b"x" for n in NAMES}
    files["extra.dll"] = b"not ours"
    packed = tmp_path / "set.tar.gz"
    _archive(packed, files, b"")
    base = tmp_path / "rt"
    base.mkdir()
    with pytest.raises(WSS.SetRefused):
        _lay(packed, base / "798580d8", "0" * 64)


def test_an_old_set_is_replaced_by_the_new_one(tmp_path):
    base = tmp_path / "rt"
    base.mkdir()
    rt = base / "798580d8"
    _old_set(base, rt)                                        # the old set with its own manifest: its names are removed
    packed, expected = _set(tmp_path)
    assert _lay(packed, rt, expected) == "laid"
    assert (rt / "llama-server.exe").read_bytes() == b"bytes of llama-server.exe"
    assert not [p for p in base.iterdir() if ".old-" in p.name]


def _old_set(base: Path, rt: Path):
    rt.mkdir()
    lines = []
    for n in NAMES:
        data = b"old " + n.encode()
        (rt / n).write_bytes(data)
        lines.append(f"{hashlib.sha256(data).hexdigest()}  ./{n}\n")
    (base / "798580d8.sha256").write_text("".join(lines))


def test_a_failed_second_move_brings_the_old_set_back_before_the_refusal(tmp_path, monkeypatch):
    import errno as _errno
    packed, expected = _set(tmp_path)
    base = tmp_path / "rt"
    base.mkdir()
    rt = base / "798580d8"
    _old_set(base, rt)
    calls = {"n": 0}
    real = os.replace

    def flaky(a, b):
        calls["n"] += 1
        if calls["n"] == 2:                                   # the second move: new -> rt
            raise OSError(_errno.EIO, "a guard holds a file")
        return real(a, b)
    monkeypatch.setattr(WSS.os, "replace", flaky)
    with pytest.raises(WSS.SetRefused):
        _lay(packed, rt, expected)
    assert all((rt / n).read_bytes() == b"old " + n.encode() for n in NAMES)
    assert not [p for p in base.iterdir() if ".old-" in p.name or ".new-" in p.name]


def test_a_move_refused_while_in_use_is_not_now_and_the_old_set_is_back(tmp_path, monkeypatch):
    packed, expected = _set(tmp_path)
    base = tmp_path / "rt"
    base.mkdir()
    rt = base / "798580d8"
    _old_set(base, rt)
    calls = {"n": 0}
    real = os.replace

    def busy(a, b):
        calls["n"] += 1
        if calls["n"] == 2:
            raise PermissionError("in use")
        return real(a, b)
    monkeypatch.setattr(WSS.os, "replace", busy)
    with pytest.raises(WSS.NotNow):
        _lay(packed, rt, expected)
    assert all((rt / n).read_bytes() == b"old " + n.encode() for n in NAMES)


def test_a_running_server_means_not_now_and_nothing_moves(tmp_path):
    packed, expected = _set(tmp_path)
    base = tmp_path / "rt"
    base.mkdir()
    rt = base / "798580d8"
    _old_set(base, rt)
    with pytest.raises(WSS.NotNow):
        WSS.lay_set(packed, rt, expected, NAMES, MANIFEST, server_running=lambda: True)
    assert rt.is_dir() and not [p for p in base.iterdir() if ".new-" in p.name]


def test_a_member_over_the_size_limit_is_refused_before_it_is_read(tmp_path, monkeypatch):
    packed, expected = _set(tmp_path)
    monkeypatch.setattr(WSS, "MAX_MEMBER_BYTES", 4)
    base = tmp_path / "rt"
    base.mkdir()
    with pytest.raises(WSS.SetRefused) as ex:
        _lay(packed, base / "798580d8", expected)
    assert str(ex.value) == "set_archive_refused"


def test_the_rights_are_given_to_the_new_folder_before_the_rename(tmp_path):
    packed, expected = _set(tmp_path)
    base = tmp_path / "rt"
    base.mkdir()
    seen = []

    def grant(folder):
        seen.append((folder.name.startswith("798580d8.new-"), folder.is_dir(), (base / "798580d8").exists()))
    WSS.lay_set(packed, base / "798580d8", expected, NAMES, MANIFEST, grant=grant)
    assert seen == [(True, True, False)]


def test_an_old_folder_with_no_rt_goes_back_first_then_the_new_set_is_laid(tmp_path):
    packed, expected = _set(tmp_path)
    base = tmp_path / "rt"
    base.mkdir()
    leftover = base / "798580d8.old-999"
    _old_set(base, leftover)                                   # the old set, cut off by a power cut, with its own manifest
    (base / "798580d8").rmdir() if (base / "798580d8").exists() else None
    assert _lay(packed, base / "798580d8", expected) == "laid"
    assert not [p for p in base.iterdir() if ".old-" in p.name]


def test_a_half_laid_set_is_not_present_so_it_is_laid_again(tmp_path):
    base = tmp_path / "rt"
    base.mkdir()
    rt = base / "798580d8"
    rt.mkdir()
    for n in NAMES:
        (rt / n).write_bytes(b"x")
    assert not WSS.set_present(rt, NAMES, MANIFEST, "0" * 64)          # no MANIFEST beside it: not there


def test_a_half_state_with_the_manifest_inside_rt_takes_its_old_names_from_there(tmp_path):
    # auditor-3 18:25:17Z, 2: rt holds the old set and its MANIFEST inside, none beside: the old names come from that MANIFEST
    packed, expected = _set(tmp_path)
    base = tmp_path / "rt"
    base.mkdir()
    rt = base / "798580d8"
    rt.mkdir()
    lines = []
    for n in NAMES:
        data = b"old " + n.encode()
        (rt / n).write_bytes(data)
        lines.append(f"{hashlib.sha256(data).hexdigest()}  ./{n}\n")
    (rt / MANIFEST).write_text("".join(lines))
    assert not WSS.set_present(rt, NAMES, MANIFEST, expected)
    assert _lay(packed, rt, expected) == "laid"
    assert WSS.set_present(rt, NAMES, MANIFEST, expected)
    assert not [p for p in base.iterdir() if ".old-" in p.name]


def test_a_manifest_that_cannot_move_beside_is_not_now_not_a_bare_oserror(tmp_path):
    # auditor-3 18:25:17Z, 1: the last move fails (here: a folder sits where the MANIFEST goes); NotNow, the set is in rt
    packed, expected = _set(tmp_path)
    base = tmp_path / "rt"
    base.mkdir()
    rt = base / "798580d8"
    (base / "798580d8.sha256").mkdir()
    with pytest.raises(WSS.NotNow):
        _lay(packed, rt, expected)
    assert sorted(p.name for p in rt.iterdir()) == sorted(NAMES + (MANIFEST,))


def test_a_stranger_file_in_an_old_folder_is_kept_and_named_not_removed(tmp_path):
    # auditor-3 18:25:17Z, 3: an .old- folder left by a power cut keeps what is not ours; the next laying does not remove it
    packed, expected = _set(tmp_path)
    base = tmp_path / "rt"
    base.mkdir()
    rt = base / "798580d8"
    _old_set(base, rt)
    stranger_dir = base / "798580d8.old-999"
    stranger_dir.mkdir()
    (stranger_dir / "stranger.txt").write_text("not ours")
    assert _lay(packed, rt, expected) == "laid"
    assert (stranger_dir / "stranger.txt").read_text() == "not ours"


def test_a_list_naming_a_file_outside_the_folder_deletes_nothing_there(tmp_path):
    # auditor MAIN 18:25:35Z, 2: a list beside rt that says ./../victim.txt is not a reason to delete it
    packed, expected = _set(tmp_path)
    base = tmp_path / "rt"
    base.mkdir()
    rt = base / "798580d8"
    _old_set(base, rt)
    (base / "victim.txt").write_text("not ours")
    (base / "798580d8.sha256").write_text("".join(
        f"{hashlib.sha256(b'x').hexdigest()}  ./{n}\n" for n in NAMES) + f"{'0' * 64}  ./../victim.txt\n")
    assert _lay(packed, rt, expected) == "laid"
    assert (base / "victim.txt").read_text() == "not ours"


def test_a_stranger_file_is_kept_through_later_layings(tmp_path):
    # auditor MAIN 18:25:35Z, 1: a file that is not ours stays through the next laying; it is never deleted by a later round
    packed, expected = _set(tmp_path)
    base = tmp_path / "rt"
    base.mkdir()
    rt = base / "798580d8"
    assert _lay(packed, rt, expected) == "laid"
    (rt / "stranger.txt").write_text("not ours")
    assert _lay(packed, rt, expected) == "laid"
    assert _lay(packed, rt, expected) == "laid"
    assert list(base.rglob("stranger.txt")), "a stranger's file was deleted"


def test_a_grant_that_fails_is_set_not_laid_and_the_new_folder_is_gone(tmp_path):
    # auditor MAIN 18:25:35Z, 3: an error of no known kind gets its own word; the new folder does not stay
    packed, expected = _set(tmp_path)
    base = tmp_path / "rt"
    base.mkdir()
    rt = base / "798580d8"

    from meshembed_node.win_launch_rights import RightsRefused

    def grant(_p):
        raise RightsRefused("the rights were not given")   # the real grant raises this, an Exception, not an OSError
    with pytest.raises(WSS.SetRefused) as ex:
        WSS.lay_set(packed, rt, expected, NAMES, MANIFEST, grant=grant)
    assert str(ex.value) == "set_not_laid"
    assert not [p for p in base.iterdir() if ".new-" in p.name]
    assert not rt.exists()


def test_a_kept_folder_is_named_once_per_start(tmp_path):
    packed, expected = _set(tmp_path)
    base = tmp_path / "rt"
    base.mkdir()
    rt = base / "798580d8"
    stranger_dir = base / "798580d8.old-777"
    stranger_dir.mkdir()
    (stranger_dir / "stranger.txt").write_text("not ours")
    said = []
    WSS.lay_set(packed, rt, expected, NAMES, MANIFEST, log=said.append)
    WSS.lay_set(packed, rt, expected, NAMES, MANIFEST, log=said.append)
    assert len([m for m in said if "kept what is not ours" in m]) == 1
