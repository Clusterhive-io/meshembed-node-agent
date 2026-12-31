"""Pure tests (no Windows): the one path function, the icacls runner with a fake subprocess, and the wiring without the three
undos that auditor-3 took out (01:51:09Z). Run in memory: no lock needed."""
import subprocess

import pytest

from meshembed_node import win_launch_env as ENV
from meshembed_node import win_launch_winapi as WA
from meshembed_node import win_launcher as L
from meshembed_node.win_launch_rights import RightsRefused

pytestmark = pytest.mark.unit


def test_the_folders_are_fixed_below_one_base_in_the_local_folder():
    p = ENV.serve_paths(r"C:\Users\someone\AppData\Local")
    assert p["base"] == r"C:\Users\someone\AppData\Local\MeshEmbed\serve"
    assert p["rt"] == p["base"] + r"\rt\798580d8"
    assert p["m"] == p["base"] + r"\m"
    assert p["s"] == p["base"] + r"\s"
    assert p["socket"] == p["s"] + r"\c.sock"
    assert ENV.CONTAINER_NAME == "MeshEmbed.Serve"


class _Done:
    def __init__(self, code, out=b""):
        self.returncode = code
        self.stdout = out
        self.stderr = out


@pytest.fixture
def windows_here(monkeypatch):
    monkeypatch.setattr(WA, "windows_dir", lambda: r"C:\Windows")


def test_icacls_code_zero_is_fine(monkeypatch, windows_here):
    monkeypatch.setattr(WA.subprocess, "run", lambda *a, **k: _Done(0))
    WA.run_icacls(["icacls", "x", "/grant", "*S-1-5-1:(OI)(CI)RX"])


def test_icacls_other_code_is_refused_with_the_word_and_no_output(monkeypatch, windows_here):
    monkeypatch.setattr(WA.subprocess, "run", lambda *a, **k: _Done(5, b"Owner: SecretUserName"))
    with pytest.raises(RightsRefused) as ex:
        WA.run_icacls(["icacls", "x"])
    assert ex.value.word == "rights_not_set"
    assert "SecretUserName" not in str(ex.value)


def test_icacls_time_over_is_refused(monkeypatch, windows_here):
    def slow(*a, **k):
        raise subprocess.TimeoutExpired(cmd="icacls", timeout=30)
    monkeypatch.setattr(WA.subprocess, "run", slow)
    with pytest.raises(RightsRefused) as ex:
        WA.run_icacls(["icacls", "x"])
    assert ex.value.word == "rights_not_set"


def test_the_program_is_always_the_full_path_whatever_word_comes_first(monkeypatch, windows_here):
    for first in ("icacls", "icacls.exe", r"D:\evil\icacls.exe", r"C:\Windows\System32\icacls.exe"):
        seen = {}

        def run(cmd, **k):
            seen["cmd"] = cmd
            return _Done(0)
        monkeypatch.setattr(WA.subprocess, "run", run)
        WA.run_icacls([first, "x", "/grant", "*S-1-5-1:(OI)(CI)RX"])
        assert seen["cmd"] == [r"C:\Windows\System32\icacls.exe", "x", "/grant", "*S-1-5-1:(OI)(CI)RX"]


def test_a_windows_folder_that_did_not_come_back_is_an_error():
    with pytest.raises(OSError):
        WA.windows_folder_from(0, r"C:\Windows")
    with pytest.raises(OSError):
        WA.windows_folder_from(12, "")
    assert WA.windows_folder_from(12, r"C:\Windows") == r"C:\Windows"


def test_icacls_is_run_with_no_shell_and_a_30_second_limit(monkeypatch, windows_here):
    seen = {}

    def run(args, **k):
        seen.update(k)
        return _Done(0)
    monkeypatch.setattr(WA.subprocess, "run", run)
    WA.run_icacls(["icacls", "x"])
    assert seen["shell"] is False and seen["timeout"] == 30


def test_the_wiring_has_no_undo_for_the_container_the_rights_or_the_socket_folder():
    for name in ("undo_container", "undo_rights", "undo_socket_folder"):
        assert name not in L.ARGS_REQUIRED
    pieces = {n: (lambda *a, **k: None) for n in L.ARGS_REQUIRED}
    steps = L.build_steps(pieces)
    for name in ("socket_folder", "container", "rights"):
        assert steps[name][1] is None
    for name in ("files", "pipe", "start"):
        assert steps[name][1] is not None or name == "start"
