"""The removal's wiring that runs on any platform (developer2, 2026-12-30; auditor-3 02:43:05Z, auditor MAIN 02:43:04Z): the looks
(task, agent, server) first; the owner by number with BA's rule; the profile's one name and masked result; no serve folder = the
profile look and exit 0; the plan shows the looks. Windows calls are parameters here."""
import os
from pathlib import Path

import pytest

from meshembed_node import win_launch_env as ENV
from meshembed_node import win_serve_remove as RM
from meshembed_node import win_serve_remove_wire as W

pytestmark = pytest.mark.unit
ME = "S-1-5-21-1-2-3-1001"


def _paths(tmp_path, folder=True):
    base = tmp_path / "MeshEmbed" / "serve"
    if folder:
        for d in (base / "rt" / "798580d8", base / "m", base / "s", base / "state"):
            d.mkdir(parents=True, exist_ok=True)
        (base / "m" / ("ab" * 32 + ".gguf")).write_bytes(b"g")
        (base / "s" / "c.sock").write_bytes(b"")
    return {"base": str(base), "rt": str(base / "rt" / "798580d8"), "m": str(base / "m"), "s": str(base / "s"),
            "socket": str(base / "s" / "c.sock")}


def _go(paths, yes, **over):
    kw = dict(paths=paths, yes=yes, task_enabled=lambda: False, agent_running=lambda: False, server_running=lambda: False,
              profile_present=lambda: False, owner_check=lambda f: True, is_link=lambda p: False,
              sweep_ledger=lambda s, m: 0, delete_profile=lambda n: 0, end_server_required=lambda: True,
              set_name="798580d8", manifest_name="798580d8.sha256", known_sets=[], nonce_store_name="n.json")
    kw.update(over)
    return W.run_remove(**kw)


def test_an_enabled_task_is_its_word_and_nothing_is_removed(tmp_path):
    p = _paths(tmp_path)
    res = _go(p, True, task_enabled=lambda: True, sweep_ledger=lambda s, m: pytest.fail("nothing may be swept"))
    assert res.word == W.TASK_STILL_ENABLED and res.rc == 1 and Path(p["socket"]).exists()


def test_a_task_that_cannot_be_asked_counts_as_enabled(tmp_path):
    p = _paths(tmp_path)

    def broken():
        raise OSError("task query failed")
    res = _go(p, True, task_enabled=broken)
    assert res.word == W.TASK_STILL_ENABLED and Path(p["socket"]).exists()


def test_a_running_agent_or_server_is_its_word_and_nothing_is_removed(tmp_path):
    p = _paths(tmp_path)
    assert _go(p, True, agent_running=lambda: True).word == W.AGENT_RUNNING
    assert _go(p, True, server_running=lambda: True).word == W.SERVER_RUNNING
    assert Path(p["socket"]).exists()


def test_a_look_that_cannot_be_asked_is_taken_for_running(tmp_path):
    p = _paths(tmp_path)

    def broken():
        raise OSError("process list failed")
    res = _go(p, True, agent_running=broken)
    assert res.word == W.LOOK_NOT_KNOWN and res.rc == 1 and Path(p["socket"]).exists()


def test_the_plan_shows_a_running_chat_by_the_look_alone(tmp_path):
    p = _paths(tmp_path)
    res = _go(p, False, server_running=lambda: True)
    assert res.word == W.SERVER_RUNNING
    assert "running" in "\n".join(RM.rows(res))


def test_the_plan_lists_what_would_go_and_removes_nothing(tmp_path):
    p = _paths(tmp_path)
    res = _go(p, False, sweep_ledger=lambda s, m: pytest.fail("the plan must not sweep"),
              delete_profile=lambda n: pytest.fail("the plan must not delete"))
    assert res.rc == 1 and Path(p["socket"]).exists()
    assert "would remove: c.sock" in "\n".join(RM.rows(res))


def test_an_idle_machine_is_removed_and_exits_zero(tmp_path):
    p = _paths(tmp_path)
    calls = []
    res = _go(p, True, delete_profile=lambda n: calls.append(n) or 0)
    assert res.rc == 0 and res.left == 0 and calls == [ENV.CONTAINER_NAME]
    assert not Path(p["base"]).exists()


def test_an_agent_that_starts_during_the_run_is_its_word_at_the_end(tmp_path):
    p = _paths(tmp_path)
    n = {"k": 0}

    def agent():
        n["k"] += 1
        return n["k"] > 1
    res = _go(p, True, agent_running=agent)
    assert res.word in (RM.AGENT_DID_NOT_END, W.AGENT_STILL_THERE) and res.rc == 1


def test_the_owner_is_compared_by_number(tmp_path):
    f = str(tmp_path / "x")
    assert W.owner_is_ours(ME, ME, f, "") == W.MINE
    assert W.owner_is_ours("S-1-5-21-9-9-9-1002", ME, f, "") == W.OTHER


def test_ba_as_owner_counts_only_under_this_accounts_local_appdata(tmp_path):
    local = tmp_path / "local"
    inside = local / "MeshEmbed" / "serve"
    outside = tmp_path / "elsewhere" / "serve"
    assert W.owner_is_ours(W.ADMINISTRATORS_SID, ME, str(inside), str(local)) == W.ELEVATED
    assert W.owner_is_ours(W.ADMINISTRATORS_SID, ME, str(outside), str(local)) == W.OTHER


def test_an_elevated_folder_is_removed_with_its_row_and_a_rerun_line_when_something_stays(tmp_path):
    p = _paths(tmp_path)
    res = _go(p, True, owner_check=lambda f: W.ELEVATED, delete_profile=lambda n: 0)
    assert res.rc == 0 and not Path(p["base"]).exists()
    assert any("elevated installation" in (st.note or "") for st in res.steps)      # a remark, not a kept line
    res2 = _go(_paths(tmp_path / "again"), True, owner_check=lambda f: W.ELEVATED, delete_profile=lambda n: 0,
               sweep_ledger=lambda s, m: 0)
    assert res2.rc == 0


def test_a_rerun_line_is_printed_when_an_elevated_run_leaves_something(tmp_path):
    p = _paths(tmp_path)
    open(p["base"] + "/state/grants.json", "w").write("[]")
    import os
    os.chmod(p["m"], 0o500)                                   # the folder cannot be emptied: something of ours stays
    try:
        res = _go(p, True, owner_check=lambda f: W.ELEVATED)
    finally:
        os.chmod(p["m"], 0o700)
    assert res.rc == 1
    assert any(W.ELEVATED_RERUN in k for st in res.steps for k in st.kept)


def test_an_owner_that_cannot_be_read_is_not_a_yes():
    assert W.owner_is_ours(None, ME, "f", "") is None
    assert W.owner_is_ours(ME, None, "f", "") is None


def test_an_owner_that_is_not_known_stops_the_run(tmp_path):
    p = _paths(tmp_path)
    res = _go(p, True, owner_check=lambda f: None)
    assert res.word == W.OWNER_NOT_KNOWN and Path(p["socket"]).exists()


def test_another_account_stops_the_run(tmp_path):
    p = _paths(tmp_path)
    res = _go(p, True, owner_check=lambda f: W.OTHER)
    assert res.word == RM.OTHER_ACCOUNT and Path(p["socket"]).exists()


def test_no_serve_folder_and_no_profile_says_nothing_of_the_chat_here_with_exit_zero(tmp_path):
    p = _paths(tmp_path, folder=False)
    res = _go(p, True, owner_check=lambda f: pytest.fail("no folder: no owner question"))
    assert res.word == W.NOTHING_OF_THE_CHAT_HERE and res.rc == 0
    assert "in this account" in "\n".join(RM.rows(res))


def test_no_serve_folder_with_a_profile_deletes_only_that_profile(tmp_path):
    p = _paths(tmp_path, folder=False)
    calls = []
    res = _go(p, True, profile_present=lambda: True, delete_profile=lambda n: calls.append(n) or 0)
    assert calls == [ENV.CONTAINER_NAME] and res.rc == 0


def test_the_profile_name_is_the_constant_and_nothing_else(tmp_path):
    calls = []
    assert W.delete_serve_profile("MeshEmbed.Other", lambda n: calls.append(n) or 0) is False
    assert calls == []
    assert W.delete_serve_profile(ENV.CONTAINER_NAME, lambda n: 0) is True


def test_the_delete_result_is_masked_so_a_negative_hresult_is_not_there():
    negative_not_there = 0x80070002 - (1 << 32)        # the signed form ctypes can give back
    assert W.delete_serve_profile(ENV.CONTAINER_NAME, lambda n: negative_not_there) is True
    assert W.delete_serve_profile(ENV.CONTAINER_NAME, lambda n: 0x80070005 - (1 << 32)) is False
