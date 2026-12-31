"""NEEDRESTART-RULE in the installer (auditor MAIN 04:00:46Z, 1a-1c): the rule is written on every install and upgrade, a failure
of any kind ends in one tagged line and never in the installer's exit, and the rule is written even when the unit layout is not
recognised. The tests run the REAL functions, extracted from install.sh, in a temporary folder (test mode only)."""
import os
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
INSTALL = (ROOT / "install.sh").read_text()


def _fn(name: str) -> str:
    start = INSTALL.index(f"{name}() {{")
    end = INSTALL.index("\n}\n", start) + 3
    return INSTALL[start:end]


def _bash(script: str, tmp_path: Path, env=None):
    e = {**os.environ, "MESHEMBED_INSTALLER_TEST_MODE": "1", **(env or {})}
    pre = ("set -euo pipefail\nwarn(){ echo \"WARN $*\"; }\nok(){ echo \"OK $*\"; }\ninfo(){ echo \"INFO $*\"; }\n"
           "units_note(){ printf 'MESHEMBED_UNITS %s %s\\n' \"$1\" \"$2\"; }\n" + _fn("install_needrestart_rule"))
    return subprocess.run(["bash", "-c", pre + script], capture_output=True, text=True, env=e, cwd=tmp_path)


def _rule_text() -> str:
    start = INSTALL.index("<<'NRRULE'\n") + len("<<'NRRULE'\n")
    end = INSTALL.index("\nNRRULE\n", start) + 1
    return INSTALL[start:end]


def test_the_rule_is_written_with_mode_0644_and_is_the_tested_text(tmp_path):
    d = tmp_path / "conf.d"; d.mkdir()
    r = _bash(f'install_needrestart_rule; echo rc=$?', tmp_path, {"MESHEMBED_NEEDRESTART_DIR": str(d),
                                                             "MESHEMBED_NEEDRESTART_TMP": str(tmp_path / ".new")})
    assert r.returncode == 0, r.stderr
    assert "MESHEMBED_UNITS needrestart_rule written" in r.stdout and "rc=0" in r.stdout
    f = d / "90-meshembed.conf"
    assert f.read_text() == _rule_text()
    assert oct(f.stat().st_mode & 0o777) == "0o644"
    assert "1;" in f.read_text().splitlines()[-1]           # a true value at the end (auditor MAIN 02:40:44Z)
    assert not (tmp_path / ".new").exists()


def test_a_folder_that_is_not_there_is_one_line_and_no_file(tmp_path):
    r = _bash('install_needrestart_rule; echo rc=$?', tmp_path, {"MESHEMBED_NEEDRESTART_DIR": str(tmp_path / "absent"),
                                                             "MESHEMBED_NEEDRESTART_TMP": str(tmp_path / ".new")})
    assert r.returncode == 0 and "MESHEMBED_UNITS needrestart_rule no_folder" in r.stdout and "rc=0" in r.stdout
    assert not (tmp_path / "absent").exists()


def test_a_write_that_fails_ends_in_one_line_and_the_installer_goes_on(tmp_path):
    d = tmp_path / "conf.d"; d.mkdir()
    bad_tmp = tmp_path / "no-such-folder" / ".new"              # the temporary file cannot be created
    r = _bash('install_needrestart_rule; echo after; echo rc=$?', tmp_path, {"MESHEMBED_NEEDRESTART_DIR": str(d),
                                                                         "MESHEMBED_NEEDRESTART_TMP": str(bad_tmp)})
    assert r.returncode == 0, r.stderr                          # set -e does not end the installer
    assert "MESHEMBED_UNITS needrestart_rule failed" in r.stdout and "after" in r.stdout and "rc=0" in r.stdout
    assert not (d / "90-meshembed.conf").exists()


def test_a_file_that_fails_perl_is_not_moved_in(tmp_path):
    d = tmp_path / "conf.d"; d.mkdir()
    fake = tmp_path / "bin"; fake.mkdir()
    (fake / "perl").write_text("#!/bin/sh\nexit 1\n"); os.chmod(fake / "perl", 0o755)
    r = _bash('install_needrestart_rule; echo rc=$?', tmp_path,
              {"MESHEMBED_NEEDRESTART_DIR": str(d), "MESHEMBED_NEEDRESTART_TMP": str(tmp_path / ".new"),
               "PATH": f"{fake}:{os.environ['PATH']}"})
    assert r.returncode == 0 and "MESHEMBED_UNITS needrestart_rule failed" in r.stdout and "rc=0" in r.stdout
    assert not (d / "90-meshembed.conf").exists() and not (tmp_path / ".new").exists()


def test_the_upgrade_writes_the_rule_even_when_the_layout_is_not_recognised(tmp_path):
    """auditor MAIN 04:00:46Z, 1a: a normal upgrade must reach the rule; the layout check returns before the old call site did."""
    d = tmp_path / "conf.d"; d.mkdir()
    pre_fns = ("set -euo pipefail\nwarn(){ echo \"WARN $*\"; }\nok(){ echo \"OK $*\"; }\ninfo(){ echo \"INFO $*\"; }\n"
               "units_note(){ printf 'MESHEMBED_UNITS %s %s\\n' \"$1\" \"$2\"; }\n"
               "_systemd_dir(){ echo /nonexistent; }\n_node_unit_layout(){ echo ''; }\n"
               "install_limits_units(){ :; }\ninstall_serve_units(){ :; }\n"
               + _fn("install_needrestart_rule") + _fn("refresh_owned_units_from_unit"))
    r = subprocess.run(["bash", "-c", pre_fns + "VENV_PY=/x/bin/python\nrefresh_owned_units_from_unit\necho done"],
                       capture_output=True, text=True, cwd=tmp_path,
                       env={**os.environ, "MESHEMBED_INSTALLER_TEST_MODE": "1", "MESHEMBED_NEEDRESTART_DIR": str(d),
                            "MESHEMBED_NEEDRESTART_TMP": str(tmp_path / ".new")})
    assert r.returncode == 0, r.stderr
    assert "MESHEMBED_UNITS needrestart_rule written" in r.stdout and "skipped:layout_not_recognised" in r.stdout
    assert (d / "90-meshembed.conf").read_text() == _rule_text()
