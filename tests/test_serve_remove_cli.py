"""The remove-serve command's looks on any platform (developer2, 2026-12-30; auditor-3 03:45:19Z): the agent and the server are read
from made-up process records; another account's process does not hinder; an unreadable process of ours is not known; the own process
is excluded by number; --look's exit codes; the task's state only from the value; the profile look's os import is present."""
import pytest

from meshembed_node import win_serve_remove_cli as CLI

pytestmark = pytest.mark.unit
ME = "DESKTOP\\alice"
RT = "C:\\Users\\alice\\AppData\\Local\\MeshEmbed\\serve\\rt\\798580d8"


def rec(pid, name, cmd, user, exe=None):
    return {"pid": pid, "name": name, "cmdline": cmd, "user": user, "exe": exe}


def test_off_windows_it_refuses_at_once_and_builds_no_seam(monkeypatch, capsys):
    monkeypatch.setattr(CLI.sys, "platform", "linux")

    def boom(*a, **k):
        raise AssertionError("no Windows seam may be built off Windows")
    monkeypatch.setattr(CLI, "build_real_seams", boom)
    assert CLI.main(["--yes"]) == 1
    assert CLI.NOT_WINDOWS in capsys.readouterr().out


def test_an_idle_machine_has_no_agent_and_no_server():
    rs = [rec(10, "explorer.exe", "explorer", ME)]
    assert CLI.look_states(rs, ME, RT, own_pid=99) == (CLI.NOT_RUNNING, CLI.NOT_RUNNING)


def test_our_agent_in_both_forms_is_running():
    assert CLI.classify_agent([rec(10, "python.exe", "C:\\py\\python.exe -m meshembed_node run", ME)], ME, 99) == CLI.RUNNING
    assert CLI.classify_agent([rec(10, "pythonw.exe", "C:\\py\\pythonw.exe -m meshembed_node", ME)], ME, 99) == CLI.RUNNING


def test_another_accounts_agent_does_not_hinder():
    rs = [rec(10, "python.exe", "python -m meshembed_node run", "DESKTOP\\bob")]
    assert CLI.classify_agent(rs, ME, 99) == CLI.NOT_RUNNING


def test_our_unreadable_python_process_is_not_known_and_an_unknown_owner_is_taken_as_ours():
    assert CLI.classify_agent([rec(10, "python.exe", None, ME)], ME, 99) == CLI.NOT_KNOWN
    assert CLI.classify_agent([rec(10, "python.exe", None, None)], ME, 99) == CLI.NOT_KNOWN


def test_the_own_process_is_excluded_by_number_only():
    rs = [rec(77, "python.exe", "python -m meshembed_node remove-serve --yes", ME)]
    assert CLI.classify_agent(rs, ME, own_pid=77) == CLI.NOT_RUNNING
    assert CLI.classify_agent(rs, ME, own_pid=78) == CLI.RUNNING          # not excluded by a word in the line


def test_our_server_by_its_path_is_running_and_a_stranger_server_is_not_ours():
    ours = [rec(20, "llama-server.exe", "llama-server", ME, exe=RT + "\\llama-server.exe")]
    assert CLI.classify_server(ours, ME, RT) == CLI.RUNNING
    theirs = [rec(20, "llama-server.exe", "llama-server", ME, exe="C:\\tools\\llama\\llama-server.exe")]
    assert CLI.classify_server(theirs, ME, RT) == CLI.NOT_RUNNING


def test_our_server_with_an_unreadable_path_is_not_known_not_nobody():
    rs = [rec(20, "llama-server.exe", None, ME, exe=None)]
    assert CLI.classify_server(rs, ME, RT) == CLI.NOT_KNOWN


def test_a_running_server_beats_an_unknown_one():
    rs = [rec(20, "llama-server.exe", None, ME, exe=None), rec(21, "llama-server.exe", "x", ME, exe=RT + "\\llama-server.exe")]
    assert CLI.classify_server(rs, ME, RT) == CLI.RUNNING


def test_the_task_state_is_read_from_the_value_only():
    assert CLI.parse_task_state("True") is True
    assert CLI.parse_task_state("False") is False
    assert CLI.parse_task_state("missing") is False
    for text in ("", "Desactivada", "Deaktiviert", "Scheduled Task State: Disabled", "None", "1"):
        with pytest.raises(OSError):
            CLI.parse_task_state(text)


def test_the_task_script_answers_missing_only_for_object_not_found():
    assert "ObjectNotFound" in CLI.TASK_SCRIPT and "throw" in CLI.TASK_SCRIPT


def test_the_profile_look_module_imports_os():
    import ast
    src = open(CLI.__file__, encoding="utf-8").read()
    tree = ast.parse(src)
    imported = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    assert "os" in imported


def test_look_exit_codes_through_main(monkeypatch, capsys):
    from meshembed_node import win_launch_env as ENV
    from meshembed_node import win_launch_winapi as WA
    monkeypatch.setattr(CLI.sys, "platform", "win32")
    monkeypatch.setattr(WA, "known_local_appdata", lambda: "C:\\Users\\alice\\AppData\\Local")
    monkeypatch.setattr(ENV, "serve_paths", lambda local: {"base": "b", "rt": RT, "m": "m", "s": "s", "socket": "x"})
    for looks, code in ((("not_running", "not_running"), 0), (("running", "not_running"), 1), (("not_running", "not_known"), 2)):
        monkeypatch.setattr(CLI, "build_real_seams", lambda serve, local, l=looks: {"looks": lambda: l})
        assert CLI.main(["--look"]) == code


def test_a_sibling_folder_named_alike_is_not_our_server():
    sibling = RT + "2\\llama-server.exe"
    rs = [rec(20, "llama-server.exe", "x", ME, exe=sibling)]
    assert CLI.classify_server(rs, ME, RT) == CLI.NOT_RUNNING


def test_the_venv_launcher_is_not_counted_its_child_is():
    launcher = dict(rec(30, "python.exe", "python -m meshembed_node run", ME), ppid=1)
    child = dict(rec(31, "python.exe", "python -m meshembed_node run", ME), ppid=30)
    own = dict(rec(40, "python.exe", "python -m meshembed_node remove-serve --yes", ME), ppid=1)
    assert CLI.classify_agent([launcher, child, own], ME, own_pid=40) == CLI.RUNNING
    # the launcher alone (its child has gone) is still an agent line of ours
    assert CLI.classify_agent([launcher, own], ME, own_pid=40) == CLI.RUNNING
    # the launcher with a child that is not the same line does not hide the launcher
    other_child = dict(rec(31, "python.exe", "something else", ME), ppid=30)
    assert CLI.classify_agent([launcher, other_child, own], ME, own_pid=40) == CLI.RUNNING


def test_the_own_process_is_excluded_by_number_even_with_its_parent():
    own = dict(rec(40, "python.exe", "python -m meshembed_node remove-serve --yes", ME), ppid=30)
    parent = dict(rec(30, "python.exe", "python -m meshembed_node remove-serve --yes", ME), ppid=1)
    assert CLI.classify_agent([parent, own], ME, own_pid=40) == CLI.RUNNING   # the parent is not our child: it stays counted


def test_the_whole_user_name_decides_the_account():
    assert CLI._same_account("PC\\anna", "PC\\anna") is True
    assert CLI._same_account("OFFICE\\anna", "PC\\anna") is False
    assert CLI._same_account("PC\\ANNA", "pc\\anna") is True


def test_a_program_under_rt_is_ours_whatever_it_is_called():
    rs = [rec(20, "setup.exe", "setup", ME, exe=RT + "\\setup.exe")]
    assert CLI.classify_server(rs, ME, RT) == CLI.RUNNING


def test_the_parser_passes_look_through_to_the_command():
    import meshembed_node.__main__ as M
    src = open(M.__file__, encoding="utf-8").read()
    assert 'p_rs.add_argument("--look"' in src
    assert '(["--look"] if args.look else [])' in src
    # the command really accepts it: main() is reached through the module's own look flag
    assert "--look" in CLI.main.__code__.co_consts or "--look" in str(CLI.main.__code__.co_consts)


def test_a_server_out_of_an_old_folder_beside_the_set_is_ours():
    rt_root = "C:\\Users\\alice\\AppData\\Local\\MeshEmbed\\serve\\rt"
    old = rt_root + "\\798580d8.old-12-abcdef01\\llama-server.exe"
    rs = [rec(20, "llama-server.exe", "x", ME, exe=old)]
    assert CLI.classify_server(rs, ME, rt_root) == CLI.RUNNING


def test_the_command_under_its_own_launcher_is_not_running_when_nothing_else_is():
    launcher = dict(rec(30, "python.exe", "python -m meshembed_node remove-serve --yes", ME), ppid=1)
    own = dict(rec(40, "python.exe", "python -m meshembed_node remove-serve --yes", ME), ppid=30)
    assert CLI.classify_agent([launcher, own], ME, own_pid=40, own_ppid=30) == CLI.NOT_RUNNING


def test_an_agent_with_a_child_of_the_same_line_is_running_not_hidden():
    agent = dict(rec(30, "python.exe", "python x.py meshembed_node run", ME), ppid=1)
    child = dict(rec(31, "python.exe", "python x.py meshembed_node run", ME), ppid=30)
    own = dict(rec(40, "python.exe", "python -m meshembed_node remove-serve --yes", ME), ppid=1)
    assert CLI.classify_agent([agent, child, own], ME, own_pid=40, own_ppid=1) == CLI.RUNNING
    assert CLI.classify_agent([agent, own], ME, own_pid=40, own_ppid=1) == CLI.RUNNING


def test_the_script_names_are_the_modules_names():
    """The script looks for our names as text. A set with a new number, or a renamed state file, must fail here, not in a run
    (auditor MAIN 05:34:06Z, 3)."""
    import os
    from meshembed_node import win_launch_env as ENV
    from meshembed_node import win_launcher as L
    from meshembed_node import win_serve_grants as G
    from meshembed_node import win_serve_remove as RM
    from meshembed_node import win_serve_stage as WSS
    here = os.path.dirname(CLI.__file__)
    ps = open(os.path.join(here, "..", "uninstall.ps1"), encoding="utf-8").read()
    assert f"$set = '{ENV.SET_W_RT}'" in ps
    for name in RM.SET_NAMES:
        assert f"'{name}'" in ps, name
    assert f"\"$set.sha256\"" in ps and ENV.MANIFEST_NAME == ENV.SET_W_RT + ".sha256"
    for name in (RM.LAST_START, G.LEDGER_NAME, L.NONCE_STORE_NAME):
        assert f"'{name}'" in ps, name
    assert "gguf(\\.part|\\.link-\\d+)?$" in ps and WSS.OURS_LINK.pattern.endswith("\\.link-\\d+$")
    assert WSS.OURS_PART.pattern.endswith("\\.gguf\\.part$")


def test_the_owner_rule_of_the_script_is_the_installers_rule():
    """The owner of the task is judged by the installer's own rule (Test-NodeTaskPrincipal in install.ps1): the same lines, word by
    word, for the owner's part (auditor-3 08:00:09Z, auditor MAIN 07:59:30Z). A bare name registered by the installer must match."""
    import os
    here = os.path.dirname(CLI.__file__)
    inst = open(os.path.join(here, "..", "install.ps1"), encoding="utf-8").read()
    unin = open(os.path.join(here, "..", "uninstall.ps1"), encoding="utf-8").read()
    for line in (
        "$uid -eq $me",
        "@($id.Name -split '\\\\', 2)",
        "@($uid -split '\\\\', 2)",
        "$theirs.Count -eq 2",
        "[string]::Equals($theirs[0], $mine[0], 'OrdinalIgnoreCase')",
        "[string]::Equals($theirs[1], $mine[1], 'OrdinalIgnoreCase')",
        "[string]::Equals($uid, $mine[-1], 'OrdinalIgnoreCase')",
        "$me -in 'S-1-5-18', 'S-1-5-19', 'S-1-5-20'",
    ):
        assert line in inst, ("installer lacks", line)
        assert line in unin, ("uninstall lacks", line)
