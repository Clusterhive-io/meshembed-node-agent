"""The first breath's look (auditor-3 02:10:08Z, auditor MAIN 02:09:16Z): the snapshot's answers through the classifier, with the
Windows calls faked (WA.list_processes, WA.open_for_end, container_of, close). Pure; run in memory."""
import pytest

from meshembed_node import win_launch_look as LK
from meshembed_node import win_launch_winapi as WA
from meshembed_node import win_launcher as L

pytestmark = pytest.mark.unit

PROG = r"C:\Users\u\AppData\Local\MeshEmbed\serve\rt\798580d8\llama-server.exe"
OUR = "S-1-15-2-1-2-3-4-5-6-7"
OTHER = "S-1-15-2-9-9-9-9-9-9-9"


class _Api:
    def __init__(self, containers=None, exit_codes=None):
        self.containers = containers or {}
        self.exit_codes = exit_codes or {}
        self.closed = []

    def exit_code(self, proc):
        return self.exit_codes.get(proc.process_handle)           # None = still running

    def container_of(self, proc):
        sid = self.containers.get(proc.process_handle)
        if sid is None:
            raise OSError("no token")
        return sid

    def close(self, h):
        self.closed.append(h)


@pytest.fixture
def snap(monkeypatch):
    box = {"entries": [], "raise": None, "end_raises": set(), "refuse_end": set()}

    def list_processes(api, exe):
        if box["raise"]:
            raise box["raise"]
        return box["entries"]

    def open_for_end(api, pid):
        if pid in box["end_raises"]:
            err = OSError("OpenProcess for end")
            err.winerror = 87                                       # 87: ended in between
            raise err
        if pid in box["refuse_end"]:
            err = OSError("OpenProcess for end")
            err.winerror = 5                                        # access denied: not gone
            raise err
        return 1000 + pid
    monkeypatch.setattr(WA, "list_processes", list_processes)
    monkeypatch.setattr(WA, "open_for_end", open_for_end)
    monkeypatch.setattr(WA, "long_form", lambda p: p)            # the Windows long form is asked on Windows only
    return box


def _look(api):
    return LK.look(api, "llama-server.exe", PROG, OUR)


def test_nobody_of_ours_is_none(snap):
    assert _look(_Api()) == ("none", [])


def test_ours_is_ours_when_path_and_container_both_agree_and_gets_the_right_to_end(snap):
    snap["entries"] = [{"pid": 7, "status": "ok", "path": PROG, "handle": 11}]
    api = _Api({11: OUR})
    kind, items = _look(api)
    assert kind == "ours" and len(items) == 1
    assert items[0].process.process_handle == 1007                # the terminate handle, not the limited one
    assert api.closed == [11]                                     # the limited handle closed once


def test_the_same_name_from_another_folder_without_our_container_blocks_nothing_and_is_closed(snap):
    snap["entries"] = [{"pid": 8, "status": "ok", "path": r"D:\other\llama-server.exe", "handle": 12}]
    api = _Api({12: OTHER})
    assert _look(api) == ("none", [])                           # not ours (classify: not_ours): no block
    assert api.closed == [12]


def test_ours_path_with_another_container_is_foreign(snap):
    snap["entries"] = [{"pid": 9, "status": "ok", "path": PROG, "handle": 13}]
    api = _Api({13: OTHER})
    assert _look(api) == ("foreign", [])


def test_a_process_whose_container_cannot_be_read_is_foreign_not_ours(snap):
    snap["entries"] = [{"pid": 10, "status": "ok", "path": PROG, "handle": 14}]
    assert _look(_Api()) == ("foreign", [])


def test_access_denied_on_the_same_name_is_foreign_and_no_error_ends_the_look(snap):
    snap["entries"] = [{"pid": 11, "status": "denied", "path": None, "handle": None}]
    assert _look(_Api()) == ("foreign", [])


def test_a_process_that_ended_between_the_list_and_the_opening_is_gone(snap):
    snap["entries"] = [{"pid": 12, "status": "gone", "path": None, "handle": None}]
    assert _look(_Api()) == ("none", [])


def test_ours_that_ended_before_it_could_be_opened_for_the_end_is_ours_with_nothing_to_end(snap):
    snap["entries"] = [{"pid": 13, "status": "ok", "path": PROG, "handle": 15}]
    snap["end_raises"] = {13}
    api = _Api({15: OUR})
    kind, items = _look(api)
    assert kind == "ours" and items == []
    assert api.closed == [15]


def test_a_failed_snapshot_raises_so_it_is_never_nobody(snap):
    snap["raise"] = OSError("CreateToolhelp32Snapshot 5")
    with pytest.raises(OSError):
        _look(_Api())


def test_a_handle_is_never_closed_twice(snap):
    snap["entries"] = [{"pid": 1, "status": "ok", "path": r"D:\x\llama-server.exe", "handle": 21},
                       {"pid": 2, "status": "ok", "path": PROG, "handle": 22}]
    api = _Api({21: OTHER, 22: OUR})
    kind, items = _look(api)
    assert sorted(api.closed) == [21, 22] and len(set(api.closed)) == 2   # each closed once
    assert kind == "ours" and len(items) == 1


def test_the_look_gives_its_items_to_the_worker_as_start_handles(snap):
    snap["entries"] = [{"pid": 7, "status": "ok", "path": PROG, "handle": 11}]
    _kind, items = _look(_Api({11: OUR}))
    assert isinstance(items[0], L.StartHandle)


def test_an_end_right_refused_for_another_reason_than_87_is_not_gone_so_the_limited_handle_goes_over(snap):
    snap["entries"] = [{"pid": 14, "status": "ok", "path": PROG, "handle": 16}]
    snap["refuse_end"] = {14}
    api = _Api({16: OUR})
    kind, items = _look(api)
    assert kind == "ours" and len(items) == 1                     # not 'all gone': the worker keeps asking
    assert items[0].process.process_handle == 16                  # the limited handle, enough for the exit code
    assert 16 not in api.closed                                   # it is handed over, not closed here


def test_a_process_ended_but_still_held_is_gone_by_its_exit_code(snap):
    snap["entries"] = [{"pid": 15, "status": "ok", "path": PROG, "handle": 17}]
    api = _Api({17: OUR}, exit_codes={1015: 0})                   # the terminate handle answers: it has ended
    kind, items = _look(api)
    assert kind == "ours" and items == []
    assert 17 in api.closed and 1015 in api.closed                # both closed, each once


def test_a_long_form_and_a_short_form_of_our_folder_compare_equal(snap, monkeypatch):
    long_name = r"C:\Users\Long Name\AppData\Local\MeshEmbed\serve\rt\798580d8\llama-server.exe"
    short_name = r"C:\Users\LONGNA~1\AppData\Local\MeshEmbed\serve\rt\798580d8\llama-server.exe"
    monkeypatch.setattr(WA, "long_form", lambda p: long_name if p in (long_name, short_name) else p)
    snap["entries"] = [{"pid": 16, "status": "ok", "path": short_name, "handle": 18}]
    kind, _items = LK.look(_Api({18: OUR}), "llama-server.exe", long_name, OUR)
    assert kind == "ours"                                         # the same program, under another spelling

