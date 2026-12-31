"""OS-UPDATE-RESTARTS-AGENT, the launcher's side (design Rev 3, auditor-3 21:41:34Z): once an hour, while a chat server runs,
the launcher reads /proc/<pid>/maps of that server and writes libs.json (pid, stale, at) into its own state folder. A read
error writes nothing and raises nothing. Nothing running: stale false, pid 0, no read."""
import json

import pytest

from meshembed_node import serve_launch as SL

pytestmark = pytest.mark.unit

LIB_MAPS = ("7f0000000000-7f0000100000 r-xp 00000000 08:01 42   "
            "/usr/lib/x86_64-linux-gnu/libgomp.so.1.0.0 (deleted)\n")
CLEAN_MAPS = "7f0000000000-7f0000100000 r-xp 00000000 08:01 42   /usr/lib/libgomp.so.1.0.0\n"


def _reader(text, calls):
    def read(pid):
        calls.append(pid)
        if isinstance(text, Exception):
            raise text
        return text
    return read


def test_the_first_look_writes_libs_json_with_the_sign(tmp_path):
    calls = []
    out = SL.maybe_look_at_libs(tmp_path, 1000.0, 123, read_maps=_reader(LIB_MAPS, calls))
    assert out is True and calls == [123]
    d = json.loads((tmp_path / "libs.json").read_text())
    assert d == {"pid": 123, "stale": True, "at": 1000}          # no path, no library name in it


def test_a_clean_process_is_written_as_not_stale(tmp_path):
    calls = []
    SL.maybe_look_at_libs(tmp_path, 1000.0, 7, read_maps=_reader(CLEAN_MAPS, calls))
    assert json.loads((tmp_path / "libs.json").read_text())["stale"] is False


def test_within_an_hour_of_the_last_look_nothing_is_read(tmp_path):
    SL.maybe_look_at_libs(tmp_path, 1000.0, 123, read_maps=_reader(LIB_MAPS, []))
    calls = []
    assert SL.maybe_look_at_libs(tmp_path, 1000.0 + 3599, 123, read_maps=_reader(LIB_MAPS, calls)) is None
    assert calls == []


def test_after_an_hour_it_looks_again(tmp_path):
    SL.maybe_look_at_libs(tmp_path, 1000.0, 123, read_maps=_reader(CLEAN_MAPS, []))
    calls = []
    SL.maybe_look_at_libs(tmp_path, 1000.0 + 3600, 123, read_maps=_reader(LIB_MAPS, calls))
    assert calls == [123]
    assert json.loads((tmp_path / "libs.json").read_text())["stale"] is True


def test_nothing_running_writes_stale_false_with_pid_zero_and_reads_nothing(tmp_path):
    calls = []
    SL.maybe_look_at_libs(tmp_path, 1000.0, None, read_maps=_reader(LIB_MAPS, calls))
    assert calls == []
    assert json.loads((tmp_path / "libs.json").read_text()) == {"pid": 0, "stale": False, "at": 1000}


def test_a_read_error_writes_nothing_and_raises_nothing(tmp_path, capsys):
    out = SL.maybe_look_at_libs(tmp_path, 1000.0, 123, read_maps=_reader(PermissionError("no"), []))
    assert out is None
    assert not (tmp_path / "libs.json").exists()
    assert "libs_error" in capsys.readouterr().out                # one word on the log, never a failed run


def test_the_file_is_mode_0644(tmp_path):
    SL.maybe_look_at_libs(tmp_path, 1000.0, 123, read_maps=_reader(LIB_MAPS, []))
    assert (tmp_path / "libs.json").stat().st_mode & 0o777 == 0o644


def test_the_process_number_is_asked_only_when_the_hour_is_due(tmp_path):
    # auditor-3 22:58:18Z, 1: the systemctl question comes after the stamp check, never every 30 s
    SL.maybe_look_at_libs(tmp_path, 1000.0, lambda: 9, read_maps=_reader(CLEAN_MAPS, []))
    asked = []

    def pid_of():
        asked.append(1)
        return 9
    SL.maybe_look_at_libs(tmp_path, 1000.0 + 60, pid_of, read_maps=_reader(CLEAN_MAPS, []))
    assert asked == []                                          # within the hour: not asked
    SL.maybe_look_at_libs(tmp_path, 1000.0 + 3600, pid_of, read_maps=_reader(CLEAN_MAPS, []))
    assert asked == [1]                                         # the hour is due: asked once


def test_after_a_read_error_the_stamp_is_written_so_the_next_try_is_in_an_hour(tmp_path):
    # auditor-3 22:58:18Z, 2: no stamp after an error meant a try every 30 s and a line each time
    SL.maybe_look_at_libs(tmp_path, 1000.0, 123, read_maps=_reader(PermissionError("no"), []))
    calls = []
    assert SL.maybe_look_at_libs(tmp_path, 1000.0 + 60, 123, read_maps=_reader(CLEAN_MAPS, calls)) is None
    assert calls == []                                          # within the hour: no second try
