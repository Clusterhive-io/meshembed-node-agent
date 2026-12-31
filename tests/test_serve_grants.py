"""The container's entry on the model file (auditor MAIN 18:12:22Z, d; MAIN 18:33:56Z cases 1-6; auditor-3 18:33:32Z 1-3).

Real files and a real hard link (m's name and the cache's name of one model); the rights are a fake ACL keyed by the FILE's
identity, as on NTFS. The rights of the real file are tested on Windows."""
import json
import os
from pathlib import Path

import pytest

from meshembed_node import win_serve_grants as G

pytestmark = pytest.mark.unit

OURS = "container-rights"
SID = "S-BOX"


class Acl:
    """Rights by file identity: {identity: {sid: rights}}. A name is not an entry; the file is."""

    def __init__(self):
        self.rights = {}

    def grant(self, path, sid):
        self.rights.setdefault(G.file_identity(path), {})[sid] = OURS

    def revoke(self, path, sid):
        mine = self.rights.get(G.file_identity(path), {})
        if sid not in mine:
            return G.ABSENT
        if mine[sid] != OURS:
            return G.OTHER
        del mine[sid]
        return G.REMOVED

    def of(self, path):
        return dict(self.rights.get(G.file_identity(path), {}))


def _world(tmp: Path):
    """The model in the cache and its hard link in m (one file, two names)."""
    cache = tmp / "cache"
    m = tmp / "m"
    cache.mkdir()
    m.mkdir()
    f = cache / "model.gguf"
    f.write_bytes(b"model bytes")
    os.link(f, m / "model.gguf")
    acl = Acl()
    led = G.Ledger(tmp / "serve", say=lambda s: None)
    (tmp / "serve").mkdir(exist_ok=True)
    return {"cache": str(f), "m": str(m / "model.gguf"), "m_dir": str(m), "cache_dir": str(cache), "acl": acl,
            "led": led, "tmp": tmp}


def _with_log(w):
    said = []
    w["led"] = G.Ledger(w["tmp"] / "serve", say=said.append)
    return said


def test_held_puts_the_entry_on_and_takes_it_off_after_the_run(tmp_path):
    w = _world(tmp_path)
    with G.held(w["led"], [w["m"], w["cache"]], SID, w["acl"].grant, w["acl"].revoke):
        assert SID in w["acl"].of(w["cache"])
    assert SID not in w["acl"].of(w["cache"])
    assert w["led"].read() == []


def test_held_takes_the_entry_off_when_the_run_ends_in_an_error_and_the_run_error_goes_up(tmp_path):
    w = _world(tmp_path)
    with pytest.raises(ValueError, match="the server died"):
        with G.held(w["led"], [w["m"], w["cache"]], SID, w["acl"].grant, w["acl"].revoke):
            raise ValueError("the server died")
    assert SID not in w["acl"].of(w["cache"])
    assert w["led"].read() == []


def test_the_line_is_written_before_the_grant(tmp_path):
    w = _world(tmp_path)
    seen = []

    def grant(p, sid):
        seen.append(len(w["led"].read()))
        w["acl"].grant(p, sid)
    G.put_on(w["led"], [w["m"], w["cache"]], SID, grant)
    assert seen == [1]


def test_case_1_crash_then_the_name_in_m_goes_the_sweep_still_takes_the_entry_off_the_cache_file(tmp_path):
    # MAIN case 1 / point 1: the line carries both names; the entry lives on the file, so it goes off through the cache name
    w = _world(tmp_path)
    G.put_on(w["led"], [w["m"], w["cache"]], SID, w["acl"].grant)
    os.unlink(w["m"])                                   # the name in m goes (another model)
    assert G.sweep(w["led"], SID, w["acl"].revoke, folders=[w["cache_dir"]]) == 0
    assert SID not in w["acl"].of(w["cache"])
    assert w["led"].read() == []


def test_case_2_ledger_damaged_is_set_aside_and_the_second_net_heals_the_entry(tmp_path):
    # MAIN case 2 / point 2: the ledger is not written over; it is set aside and named; the model folders heal the entry
    w = _world(tmp_path)
    G.put_on(w["led"], [w["m"], w["cache"]], SID, w["acl"].grant)
    w["led"].path.write_text("{cut")
    said = _with_log(w)
    assert G.sweep(w["led"], SID, w["acl"].revoke, said.append, folders=[w["m_dir"], w["cache_dir"]]) == 0
    assert SID not in w["acl"].of(w["cache"])
    aside = list((tmp_path / "serve").glob("grants.bad-*.json"))
    assert aside and aside[0].read_text() == "{cut"
    assert any("set aside" in s for s in said)
    assert not w["led"].path.exists() or w["led"].read() == []


def test_case_3_a_line_of_another_account_is_struck_and_the_owners_entry_is_untouched(tmp_path):
    # MAIN case 3 / point 3: the account comes from the code; a line with another one is struck and named, nothing on the file
    w = _world(tmp_path)
    w["acl"].rights.setdefault(G.file_identity(w["cache"]), {})["S-OWNER"] = "owner-rights"
    w["led"].write([{"paths": [w["m"]], "sid": "S-OWNER", "identity": list(G.file_identity(w["m"])), "when": 0}])
    said = _with_log(w)
    assert G.sweep(w["led"], SID, w["acl"].revoke, said.append) == 0
    assert w["acl"].of(w["cache"]) == {"S-OWNER": "owner-rights"}
    assert w["led"].read() == []
    assert any("another account" in s for s in said)


def test_case_4_a_removal_that_raises_keeps_its_line_is_named_once_and_the_sweep_goes_on(tmp_path):
    # MAIN case 4 / point 4: the sweep does not raise into the agent's start; the other line is still settled
    w = _world(tmp_path)
    other = tmp_path / "other.gguf"
    other.write_bytes(b"second model")
    G.put_on(w["led"], [w["m"], w["cache"]], SID, w["acl"].grant)
    G.put_on(w["led"], [str(other)], SID, w["acl"].grant)

    def revoke(path, sid):
        if path == str(other):
            raise RuntimeError("icacls")
        return w["acl"].revoke(path, sid)
    said = _with_log(w)
    assert G.sweep(w["led"], SID, revoke, said.append) == 1           # the first line is settled, the second kept
    assert SID not in w["acl"].of(w["cache"])
    assert [e["paths"] for e in w["led"].read()] == [[str(other)]]
    G.sweep(w["led"], SID, revoke, said.append)
    assert len([s for s in said if "not taken off" in s]) == 1        # named once per start


def test_case_5_held_server_error_and_removal_error_the_caller_sees_the_server_error_and_the_removal_is_logged(tmp_path):
    # MAIN case 5 / point 5
    w = _world(tmp_path)

    def bad(path, sid):
        raise RuntimeError("icacls")
    said = _with_log(w)
    with pytest.raises(ValueError, match="the server died"):
        with G.held(w["led"], [w["m"], w["cache"]], SID, w["acl"].grant, bad, said.append):
            raise ValueError("the server died")
    assert any("RuntimeError" in s and "line kept" in s for s in said)   # the removal's kind is in the log
    assert len(w["led"].read()) == 1                       # the line stays for the sweep


def test_case_6_a_file_that_is_not_there_is_refused_with_a_word_and_no_line_or_grant_is_made(tmp_path):
    # MAIN case 6 / point 6
    w = _world(tmp_path)
    granted = []
    with pytest.raises(G.GrantRefused) as ex:
        G.put_on(w["led"], [str(tmp_path / "nowhere.gguf")], SID, lambda p, s: granted.append(p))
    assert str(ex.value) == "grant_no_identity"
    assert granted == []
    assert w["led"].read() == []


def test_point_1_the_entry_with_our_rights_goes_off_and_the_other_entries_on_the_file_stay(tmp_path):
    # auditor-3 18:33:32Z, 1: SYSTEM, the administrators and the owner are on every real file; only ours goes
    w = _world(tmp_path)
    for other in ("S-SYSTEM", "S-ADMINS", "S-OWNER"):
        w["acl"].rights.setdefault(G.file_identity(w["cache"]), {})[other] = "theirs"
    G.put_on(w["led"], [w["m"], w["cache"]], SID, w["acl"].grant)
    assert G.sweep(w["led"], SID, w["acl"].revoke) == 0
    assert w["acl"].of(w["cache"]) == {"S-SYSTEM": "theirs", "S-ADMINS": "theirs", "S-OWNER": "theirs"}


def test_point_1_our_sid_with_other_rights_stays_and_is_named_once_per_start(tmp_path):
    w = _world(tmp_path)
    G.put_on(w["led"], [w["m"], w["cache"]], SID, w["acl"].grant)
    w["acl"].rights[G.file_identity(w["cache"])][SID] = "someone-changed-it"
    said = _with_log(w)
    G.sweep(w["led"], SID, w["acl"].revoke, said.append)
    G.sweep(w["led"], SID, w["acl"].revoke, said.append)
    assert w["acl"].of(w["cache"]) == {SID: "someone-changed-it"}
    assert len([s for s in said if "other rights kept" in s]) == 1
    assert len(w["led"].read()) == 1


def test_point_2_a_crash_after_the_grant_is_settled_by_the_sweep_at_the_next_start(tmp_path):
    w = _world(tmp_path)
    G.put_on(w["led"], [w["m"], w["cache"]], SID, w["acl"].grant)      # killed here: no removal runs
    assert SID in w["acl"].of(w["cache"])
    assert G.sweep(w["led"], SID, w["acl"].revoke) == 0
    assert SID not in w["acl"].of(w["cache"]) and w["led"].read() == []


def test_the_second_net_takes_off_our_entry_on_a_model_with_no_line(tmp_path):
    # the line is lost and the entry is still on the file: the model folders find it
    w = _world(tmp_path)
    w["acl"].grant(w["cache"], SID)
    assert G.sweep(w["led"], SID, w["acl"].revoke, folders=[w["m_dir"], w["cache_dir"]]) == 0
    assert SID not in w["acl"].of(w["cache"])


def test_a_grant_that_fails_leaves_a_line_the_sweep_settles(tmp_path):
    w = _world(tmp_path)

    def grant(p, sid):
        raise RuntimeError("icacls")
    with pytest.raises(RuntimeError):
        G.put_on(w["led"], [w["m"], w["cache"]], SID, grant)
    assert len(w["led"].read()) == 1
    assert G.sweep(w["led"], SID, w["acl"].revoke) == 0
    assert w["led"].read() == []


def test_case_7_a_grant_whose_read_back_fails_is_taken_off_at_once_and_the_grant_error_goes_up(tmp_path):
    # MAIN 18:37:12Z, case 7: the grant goes on, then its read-back raises; the entry is off right after and no line is left
    w = _world(tmp_path)

    def half(path, sid):
        w["acl"].grant(path, sid)
        raise RuntimeError("read back differs")
    with pytest.raises(RuntimeError, match="read back differs"):
        with G.held(w["led"], [w["m"], w["cache"]], SID, half, w["acl"].revoke):
            pass
    assert SID not in w["acl"].of(w["cache"])
    assert w["led"].read() == []


def test_the_second_net_names_an_inherited_entry_in_a_model_folder_and_removes_nothing(tmp_path):
    # MAIN 19:49:57Z: the owner's own model folder may hand an entry down; the sweep names it and takes nothing off
    w = _world(tmp_path)
    w["acl"].rights.setdefault(G.file_identity(w["cache"]), {})[SID] = "from-folder"
    said = _with_log(w)
    assert G.sweep(w["led"], SID, w["acl"].revoke, said.append, folders=[w["m_dir"]]) == 0
    assert w["acl"].of(w["cache"]) == {SID: "from-folder"}
    assert len([s for s in said if "other rights kept" in s]) == 1
