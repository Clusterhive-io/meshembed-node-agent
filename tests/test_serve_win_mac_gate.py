"""WIN-MAC-SERVE PR 1 (rev 3, W6): the per-OS gate behind MESHEMBED_SERVE_WIN_MAC, off by default.
Flag off = the old answer (serve_linux_only). Flag on = never a served model in this PR (the launcher is not built): a
daemon that is admin, or cannot be verified, is refused by name; a verified non-admin daemon gets serve_launcher_not_built.
"""
from __future__ import annotations

import subprocess
from types import SimpleNamespace

import pytest

from meshembed_node import serve_duty as SDY

pytestmark = pytest.mark.unit      # auditor-3 LOW (19:01Z): the node unit tier runs these in its own pinned environment

WIN_ON = {"MESHEMBED_SERVE": "1", SDY.WIN_MAC_GATE_ENV: "1"}
ADMIN_GROUPS = ('"BUILTIN\\Administrators","Alias","S-1-5-32-544","Enabled group"\n'
                '"BUILTIN\\Users","Alias","S-1-5-32-545","Enabled group"\n')
STD_GROUPS = '"BUILTIN\\Users","Alias","S-1-5-32-545","Enabled group"\n'
DENY_ONLY_ADMIN = '"BUILTIN\\Administrators","Alias","S-1-5-32-544","Group used for deny only"\n'
SYS32 = "C:\\Windows\\System32\\whoami.exe"


def _whoami(stdout):
    def run(*a, **k):
        return SimpleNamespace(stdout=stdout, returncode=0)
    return run


def test_flag_off_is_the_old_answer_on_windows_and_macos():
    assert SDY.why_off({"MESHEMBED_SERVE": "1"}, platform="win32") == "serve_linux_only"
    assert SDY.why_off({"MESHEMBED_SERVE": "1"}, platform="darwin") == "serve_linux_only"
    assert SDY.why_off({"MESHEMBED_SERVE": "1", SDY.WIN_MAC_GATE_ENV: "0"}, platform="win32") == "serve_linux_only"


def _sys32(monkeypatch):
    monkeypatch.setattr(SDY, "_win_whoami_path", lambda: SYS32)


def test_windows_admin_token_is_refused_by_name(monkeypatch):
    _sys32(monkeypatch)
    monkeypatch.setattr(subprocess, "run", _whoami(ADMIN_GROUPS))
    assert SDY.why_off(WIN_ON, platform="win32") == "daemon_admin_or_unverified"


def test_windows_non_admin_is_still_off_because_the_launcher_is_not_built(monkeypatch):
    _sys32(monkeypatch)
    monkeypatch.setattr(subprocess, "run", _whoami(STD_GROUPS))
    assert SDY.why_off(WIN_ON, platform="win32") == "serve_launcher_not_built"


def test_windows_unverifiable_token_fails_closed(monkeypatch):
    _sys32(monkeypatch)
    def boom(*a, **k):
        raise OSError("whoami missing")
    monkeypatch.setattr(subprocess, "run", boom)
    assert SDY.why_off(WIN_ON, platform="win32") == "daemon_admin_or_unverified"
    monkeypatch.setattr(subprocess, "run", _whoami(""))           # empty output: cannot verify -> admin
    assert SDY.why_off(WIN_ON, platform="win32") == "daemon_admin_or_unverified"


MACOS_ADMIN_GID = 80                      # the 'admin' group on macOS


@pytest.fixture
def macos_admin_group(monkeypatch):
    import grp
    monkeypatch.setattr(grp, "getgrnam", lambda name: SimpleNamespace(gr_gid=MACOS_ADMIN_GID) if name == "admin" else KeyError(name))


def test_macos_root_or_admin_group_is_refused(monkeypatch, macos_admin_group):
    monkeypatch.setattr(SDY.os, "getuid", lambda: 0)
    assert SDY.why_off(WIN_ON, platform="darwin") == "daemon_admin_or_unverified"
    monkeypatch.setattr(SDY.os, "getuid", lambda: 501)
    monkeypatch.setattr(SDY.os, "getgroups", lambda: [20, MACOS_ADMIN_GID])
    assert SDY.why_off(WIN_ON, platform="darwin") == "daemon_admin_or_unverified"


def test_macos_non_admin_is_still_off_because_the_launcher_is_not_built(monkeypatch, macos_admin_group):
    monkeypatch.setattr(SDY.os, "getuid", lambda: 501)
    monkeypatch.setattr(SDY.os, "getgroups", lambda: [20, 501])
    assert SDY.why_off(WIN_ON, platform="darwin") == "serve_launcher_not_built"


def test_the_gate_never_starts_a_model_in_this_pr(monkeypatch):
    monkeypatch.setattr(subprocess, "run", _whoami(STD_GROUPS))
    for plat in ("win32", "darwin"):
        assert SDY.why_off(WIN_ON, platform=plat) is not None


def test_linux_is_unchanged_with_the_flag_on(tmp_path):
    unit = tmp_path / "meshembed-serve-launch.service"
    assert SDY.why_off(WIN_ON, platform="linux", unit=unit) == "serve_not_installed"


def test_windows_whoami_is_run_by_an_absolute_system_path_never_a_variable(monkeypatch):
    seen = []
    def run(argv, **k):
        seen.append(argv)
        return SimpleNamespace(stdout=STD_GROUPS, returncode=0)
    _sys32(monkeypatch)
    monkeypatch.setattr(subprocess, "run", run)
    SDY.why_off(WIN_ON, platform="win32")
    assert seen and "%" not in seen[0][0] and seen[0][0] == SYS32


def test_windows_sid_must_be_an_exact_csv_field_not_a_substring(monkeypatch):
    _sys32(monkeypatch)
    monkeypatch.setattr(subprocess, "run", _whoami('"BUILTIN\\Users","Alias","S-1-5-32-5440","x"\n'))
    assert SDY.why_off(WIN_ON, platform="win32") == "serve_launcher_not_built"


def test_windows_deny_only_admin_sid_is_still_admin(monkeypatch):
    _sys32(monkeypatch)
    monkeypatch.setattr(subprocess, "run", _whoami(DENY_ONLY_ADMIN))
    assert SDY.why_off(WIN_ON, platform="win32") == "daemon_admin_or_unverified"


def test_windows_path_unresolvable_fails_closed(monkeypatch):
    def no_path():
        raise OSError("GetSystemDirectoryW failed")
    monkeypatch.setattr(SDY, "_win_whoami_path", no_path)
    assert SDY.why_off(WIN_ON, platform="win32") == "daemon_admin_or_unverified"


def test_a_failed_whoami_run_is_unverified_not_non_admin(monkeypatch):
    _sys32(monkeypatch)
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: SimpleNamespace(stdout=STD_GROUPS, returncode=1))
    assert SDY.why_off(WIN_ON, platform="win32") == "daemon_admin_or_unverified"


def test_blank_whoami_output_is_unverified_not_non_admin(monkeypatch):
    _sys32(monkeypatch)
    monkeypatch.setattr(subprocess, "run", _whoami("\n"))
    assert SDY.why_off(WIN_ON, platform="win32") == "daemon_admin_or_unverified"


def test_garbage_whoami_output_is_unverified_not_non_admin(monkeypatch):
    _sys32(monkeypatch)
    monkeypatch.setattr(subprocess, "run", _whoami("garbage\n"))
    assert SDY.why_off(WIN_ON, platform="win32") == "daemon_admin_or_unverified"
