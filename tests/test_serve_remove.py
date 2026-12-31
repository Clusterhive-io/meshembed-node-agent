"""The serve side's removal (developer2, 2026-12-30; MAIN 02:31:43Z, 02:34:24Z, 02:34:30Z; auditor-3 02:34:23Z): printing touches
nothing; the way is asked first; the agent ends first; only our own name forms; a person's file survives; a file in use is named and
the run goes on; the exit code 0 only when nothing of ours is left. Temp folders only."""
import inspect
from pathlib import Path

import pytest

from meshembed_node import win_serve_remove as R

pytestmark = pytest.mark.unit

SET = "798580d8"
MAN = SET + ".sha256"
SHA64 = "ab" * 32
CONTAINER = "MeshEmbed.Serve"


def _tree(local: Path):
    base = local / "MeshEmbed" / "serve"
    rt = base / "rt" / SET
    m, s, state = base / "m", base / "s", base / "state"
    for d in (rt, m, s, state):
        d.mkdir(parents=True)
    for n in R.SET_NAMES:
        (rt / n).write_bytes(b"x")
    (base / "rt" / MAN).write_bytes(b"m")
    (base / "rt" / (SET + ".new-5")).mkdir()
    (base / "rt" / (SET + ".new-5") / "llama-server.exe").write_bytes(b"x")
    old = base / "rt" / "deadbeef"
    old.mkdir()
    (old / "llama-server.exe").write_bytes(b"o")
    (base / "rt" / "deadbeef.sha256").write_bytes(b"o")
    (m / (SHA64 + ".gguf")).write_bytes(b"g")
    (m / (SHA64 + ".gguf.part")).write_bytes(b"p")
    (m / (SHA64 + ".gguf.link-7")).write_bytes(b"l")
    (s / "c.sock").write_bytes(b"")
    (state / R.LAST_START).write_text("1")
    (state / "serve-plan-nonces.json").write_text("[]")
    (state / R.G.LEDGER_NAME).write_text("[]")
    return {"base": str(base), "rt": str(rt), "m": str(m), "s": str(s), "socket": str(s / "c.sock")}


def _nothing(name):
    def boom(*a, **k):
        raise AssertionError(f"printing must not call {name}")
    return boom


def _run(paths, yes=True, **over):
    kw = dict(paths=paths, yes=yes, set_name=SET, manifest_name=MAN, known_sets=["deadbeef", SET],
              nonce_store_name="serve-plan-nonces.json", container_name=CONTAINER,
              end_agent=lambda: True, end_server=lambda: True,
              sweep_ledger=lambda state, m: 0, delete_profile=lambda n: True,
              is_link=lambda p: False, is_installing_account=lambda: True)
    kw.update(over)
    return R.remove(**kw)


def test_both_guards_are_required_no_default_says_all_is_well():
    sig = inspect.signature(R.remove)
    assert sig.parameters["is_link"].default is inspect.Parameter.empty
    assert sig.parameters["is_installing_account"].default is inspect.Parameter.empty


def test_printing_calls_none_of_the_changing_calls(tmp_path):
    paths = _tree(tmp_path)
    res = _run(paths, yes=False, end_agent=_nothing("end_agent"), end_server=_nothing("end_server"),
               sweep_ledger=_nothing("sweep_ledger"), delete_profile=_nothing("delete_profile"))
    assert res.rc == 1 and res.left > 0
    assert Path(paths["socket"]).exists() and (Path(paths["m"]) / (SHA64 + ".gguf")).exists()


def test_the_agent_that_does_not_end_stops_everything(tmp_path):
    paths = _tree(tmp_path)
    res = _run(paths, end_agent=lambda: False, sweep_ledger=_nothing("sweep_ledger"))
    assert res.word == R.AGENT_DID_NOT_END and res.rc == 1
    assert Path(paths["socket"]).exists()


def test_another_account_removes_nothing_and_is_not_clean(tmp_path):
    paths = _tree(tmp_path)
    res = _run(paths, is_installing_account=lambda: False, end_agent=_nothing("end_agent"))
    assert res.word == R.OTHER_ACCOUNT and res.rc == 1
    assert Path(paths["socket"]).exists()


def test_a_running_server_stops_before_anything_is_removed(tmp_path):
    paths = _tree(tmp_path)
    res = _run(paths, end_server=lambda: False, sweep_ledger=_nothing("sweep_ledger"))
    assert res.word == "server_still_running"
    assert Path(paths["socket"]).exists()


def test_a_full_run_leaves_nothing_of_ours_and_exits_zero(tmp_path):
    paths = _tree(tmp_path)
    calls = []
    res = _run(paths, delete_profile=lambda n: calls.append(n) or True)
    assert res.word == "" and res.left == 0 and res.rc == 0
    assert calls == [CONTAINER]
    assert not Path(paths["base"]).exists()
    assert not (tmp_path / "MeshEmbed").exists()


def test_a_link_on_rt_stops_the_whole_run_and_nothing_behind_it_goes(tmp_path):
    paths = _tree(tmp_path)
    res = _run(paths, is_link=lambda p: p == paths["rt"], end_agent=_nothing("end_agent"))
    assert res.word == R.LINK_ON_THE_WAY and res.rc == 1
    assert (Path(paths["m"]) / (SHA64 + ".gguf")).exists() and Path(paths["socket"]).exists()


def test_a_link_on_the_serve_folder_is_asked_first_and_nothing_is_removed(tmp_path):
    paths = _tree(tmp_path)
    res = _run(paths, is_link=lambda p: p == paths["base"], end_agent=_nothing("end_agent"))
    assert res.word == R.LINK_ON_THE_WAY
    assert (Path(paths["m"]) / (SHA64 + ".gguf")).exists()


def test_a_persons_old_folder_keeps_its_file(tmp_path):
    paths = _tree(tmp_path)
    o = Path(paths["rt"]).parent / (SET + ".old-mybackup")
    o.mkdir()
    (o / "my-notes.txt").write_text("mine")
    res = _run(paths)
    assert (o / "my-notes.txt").exists() and o.exists()
    assert any("mybackup" in k for st in res.steps for k in st.kept)


def test_our_old_form_goes_by_its_set_names_only(tmp_path):
    paths = _tree(tmp_path)
    o = Path(paths["rt"]).parent / (SET + ".old-12-abcdef01")
    o.mkdir()
    (o / "llama-server.exe").write_bytes(b"x")
    (o / "my-notes.txt").write_text("mine")
    res = _run(paths)
    assert not (o / "llama-server.exe").exists()          # our set file goes by its name
    assert (o / "my-notes.txt").exists() and o.exists()   # a person's file in it stays, the folder with it
    assert res.rc == 0                                    # a foreign file is not counted as ours


def test_a_file_in_use_is_named_and_the_run_goes_on(tmp_path, monkeypatch):
    paths = _tree(tmp_path)
    real = Path.unlink

    def locked(self, *a, **k):
        if self.name == "llama-server.exe" and self.parent.name == SET:
            raise PermissionError(13, "in use")
        return real(self, *a, **k)
    monkeypatch.setattr(Path, "unlink", locked)
    res = _run(paths)
    assert res.rc == 1
    assert not (Path(paths["m"]) / (SHA64 + ".gguf")).exists()          # the rest went on
    assert any("not removed" in k for st in res.steps for k in st.kept)


def test_the_ledger_and_its_set_aside_copies_stay_while_an_entry_is_kept(tmp_path):
    paths = _tree(tmp_path)
    bad = Path(paths["base"]) / "state" / "grants.bad-1.json"
    bad.write_text("[]")
    res = _run(paths, sweep_ledger=lambda state, m: 1)
    assert (Path(paths["base"]) / "state" / R.G.LEDGER_NAME).exists() and bad.exists()
    assert res.rc == 1


def test_a_failed_profile_delete_leaves_one(tmp_path):
    paths = _tree(tmp_path)
    res = _run(paths, delete_profile=lambda n: False)
    assert res.rc == 1 and res.left >= 1


def test_a_foreign_file_in_m_stays_and_exits_zero(tmp_path):
    paths = _tree(tmp_path)
    (Path(paths["m"]) / "my-own-model.gguf").write_bytes(b"not ours")
    res = _run(paths)
    assert (Path(paths["m"]) / "my-own-model.gguf").exists()
    assert res.rc == 0


def test_the_rows_carry_names_only(tmp_path):
    paths = _tree(tmp_path)
    (Path(paths["m"]) / "kept.gguf").write_bytes(b"k")
    res = _run(paths)
    text = "\n".join(R.rows(res))
    assert str(tmp_path) not in text and "kept.gguf" in text


def test_a_link_that_leads_nowhere_is_still_a_link(tmp_path):
    paths = _tree(tmp_path)
    import shutil
    shutil.rmtree(paths["m"])
    Path(paths["m"]).symlink_to(tmp_path / "nowhere")                  # a link to nothing: lexists sees it
    import os
    res = _run(paths, is_link=os.path.islink, end_agent=_nothing("end_agent"))
    assert res.word == R.LINK_ON_THE_WAY and res.rc == 1


def test_a_question_that_cannot_be_asked_says_its_word_before_anything_is_done(tmp_path):
    paths = _tree(tmp_path)

    def broken(p):
        raise OSError("no answer")
    res = _run(paths, is_link=broken, end_agent=_nothing("end_agent"))
    assert res.word == R.WAY_NOT_ASKED and res.rc == 1
    assert Path(paths["socket"]).exists()


def test_a_question_that_fails_during_the_run_is_counted_and_nothing_behind_it_goes(tmp_path):
    paths = _tree(tmp_path)
    calls = {"n": 0}

    def flaky(p):
        calls["n"] += 1
        if calls["n"] > 7 and p.endswith("c.sock"):                      # the way was asked; a later question fails
            raise OSError("no answer")
        return False
    res = _run(paths, is_link=flaky)
    assert res.rc == 1 and Path(paths["socket"]).exists()


def test_the_plan_says_would_remove_and_names_the_way_to_run_it(tmp_path):
    paths = _tree(tmp_path)
    res = _run(paths, yes=False)
    text = "\n".join(R.rows(res))
    assert "would remove: llama-server.exe" in text
    assert "removed: " not in text.replace("would remove", "")
    assert text.rstrip().endswith("Nothing was changed. To remove, add --yes.")


def test_the_plan_marks_folders_as_conditional_and_lists_the_socket_as_removed(tmp_path):
    paths = _tree(tmp_path)
    res = _run(paths, yes=False)
    text = "\n".join(R.rows(res))
    assert "goes if nothing foreign is in it" in text
    assert "kept: c.sock" not in text and "would remove: c.sock" in text


def test_a_failed_sweep_keeps_the_state_files_and_the_run_goes_on(tmp_path):
    paths = _tree(tmp_path)

    def bad(state, m):
        raise RuntimeError("the rights could not be read")
    res = _run(paths, sweep_ledger=bad)
    state = Path(paths["base"]) / "state"
    assert (state / R.LAST_START).exists() and (state / R.G.LEDGER_NAME).exists()
    assert not Path(paths["m"], SHA64 + ".gguf").exists()               # the model folder was still done
    assert res.rc == 1


def test_an_older_set_keeps_a_persons_file_and_loses_only_our_names(tmp_path):
    paths = _tree(tmp_path)
    old = Path(paths["rt"]).parent / "deadbeef"
    (old / "notes.txt").write_text("mine")
    res = _run(paths)
    assert not (old / "llama-server.exe").exists()
    assert (old / "notes.txt").exists()
    assert res.rc == 0


def test_a_link_in_the_new_or_old_folders_is_named_and_not_entered(tmp_path):
    import os
    paths = _tree(tmp_path)
    rtp = Path(paths["rt"]).parent
    target = tmp_path / "theirs"
    target.mkdir()
    (target / "llama-server.exe").write_bytes(b"theirs")
    os.symlink(target, rtp / (SET + ".old-1-abcdef01"))
    res = _run(paths, is_link=lambda p: os.path.islink(p))
    assert (target / "llama-server.exe").exists()
    assert any("link: nothing touched" in k for st in res.steps for k in st.kept)


def test_a_stranger_file_directly_in_serve_is_named_by_its_name(tmp_path):
    paths = _tree(tmp_path)
    serve = Path(paths["base"])
    (serve / "stranger.txt").write_text("theirs")
    res = _run(paths)
    assert any(k.startswith("stranger.txt") and "not ours" in k for st in res.steps for k in st.kept)
    assert (serve / "stranger.txt").read_text() == "theirs"
    assert res.rc == 0
