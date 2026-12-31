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
MEDIUM = 0x2000                                   # SECURITY_MANDATORY_MEDIUM_RID: an ordinary process token
HIGH = 0x3000                                     # SECURITY_MANDATORY_HIGH_RID


def _token(monkeypatch, admins, rid=MEDIUM, raises=None):
    """The process token as admin_token reads it (the ruling of 12-27, Q2): Administrators enabled or not, the integrity RID."""
    from meshembed_node import admin_token as AT

    def read():
        if raises is not None:
            raise raises
        return admins, rid
    monkeypatch.setattr(AT, "_read_token", read)


def test_flag_off_is_the_old_answer_on_windows_and_macos():
    assert SDY.why_off({"MESHEMBED_SERVE": "1"}, platform="win32") == "serve_linux_only"
    assert SDY.why_off({"MESHEMBED_SERVE": "1"}, platform="darwin") == "serve_linux_only"
    assert SDY.why_off({"MESHEMBED_SERVE": "1", SDY.WIN_MAC_GATE_ENV: "0"}, platform="win32") == "serve_linux_only"


def test_windows_administrator_with_rights_switched_on_is_refused_by_name(monkeypatch):
    _token(monkeypatch, admins=True)
    assert SDY.why_off(WIN_ON, platform="win32") == "daemon_admin_or_unverified"


def test_windows_high_integrity_without_the_group_is_refused(monkeypatch):
    _token(monkeypatch, admins=False, rid=HIGH)
    assert SDY.why_off(WIN_ON, platform="win32") == "daemon_admin_or_unverified"


def test_windows_administrator_under_a_filtered_token_is_not_refused(monkeypatch):
    # the single-account computer under UAC: the person IS in the Administrators group, the process runs filtered (the group is
    # deny-only, medium integrity). The ruling says the rights switched on are the test, not the membership.
    _token(monkeypatch, admins=False, rid=MEDIUM)
    assert SDY.why_off(WIN_ON, platform="win32") == "serve_launcher_not_built"


def test_windows_standard_user_is_not_refused(monkeypatch):
    _token(monkeypatch, admins=False, rid=MEDIUM)
    assert SDY.why_off(WIN_ON, platform="win32") == "serve_launcher_not_built"


def test_windows_unverifiable_token_fails_closed(monkeypatch):
    _token(monkeypatch, admins=False, raises=OSError("CheckTokenMembership"))
    assert SDY.why_off(WIN_ON, platform="win32") == "daemon_admin_or_unverified"


def test_windows_the_admin_check_is_the_process_token_not_a_command(monkeypatch):
    # no whoami, no subprocess: the answer comes from admin_token's read of this process
    def no_run(*a, **k):
        raise AssertionError("the admin check must not start a program")
    monkeypatch.setattr(subprocess, "run", no_run)
    _token(monkeypatch, admins=False, rid=MEDIUM)
    assert SDY.why_off(WIN_ON, platform="win32") == "serve_launcher_not_built"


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
    _token(monkeypatch, admins=False, rid=MEDIUM)
    for plat in ("win32", "darwin"):
        assert SDY.why_off(WIN_ON, platform=plat) is not None


def test_linux_is_unchanged_with_the_flag_on(tmp_path):
    unit = tmp_path / "meshembed-serve-launch.service"
    assert SDY.why_off(WIN_ON, platform="linux", unit=unit) == "serve_not_installed"


