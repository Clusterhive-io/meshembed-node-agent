"""NO-UNINSTALL-WAY, Linux: node-agent/uninstall-linux.sh under a temporary root (auditor MAIN 11:31:07Z, item 1).

Cases: list only changes nothing; no yes and no terminal changes nothing; --yes removes and a second run finds 0;
n and y typed at a terminal; a link alone is removed; a foreign unit stays; a folder that is a link is kept and the
run exits 1; the key goes to curl on standard input and never on its command line; an answer that is HTML with 200
is not a yes. Unit tier (pytestmark below); no systemd, no network, no real key."""
from __future__ import annotations

import os
import stat
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

SCRIPT = Path(__file__).resolve().parents[1] / "uninstall-linux.sh"
KEY = "deadbeef" * 8  # a visibly test value
URL = "http://127.0.0.1:9"  # nothing listens here; the fake curl answers instead


def _write(p: Path, text: str = "x\n") -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def _install(root: Path) -> None:
    """What the installer leaves: a unit, the pause helper, our folder with its .env, a root copy of the key."""
    _write(root / "usr/local/sbin/meshembed-node-pause")
    _write(root / "etc/systemd/system/meshembed-node.service", "[Unit]\n")
    _write(root / "etc/systemd/system/multi-user.target.wants/meshembed-node.service")
    _write(root / "var/lib/meshembed-node/.meshembed/.env",
           f"MESHEMBED_NODE_API_KEY={KEY}\nMESHEMBED_BACKEND={URL}\n")
    _write(root / "opt/meshembed-node/.keep")


def _fake_curl(bin_dir: Path, body: str, log: Path) -> None:
    """A curl that records its argv and standard input, then answers with body."""
    bin_dir.mkdir(parents=True, exist_ok=True)
    script = bin_dir / "curl"
    script.write_text(
        "#!/bin/sh\n"
        f"printf '%s\\n' \"$@\" > '{log}.argv'\n"
        f"cat > '{log}.stdin'\n"
        f"printf '%s' '{body}'\n",
        encoding="utf-8",
    )
    script.chmod(script.stat().st_mode | stat.S_IXUSR)


def _env(root: Path, path_prefix: Path | None = None) -> dict:
    env = dict(os.environ)
    env["MESHEMBED_UNINSTALL_TEST"] = "1"
    env["MESHEMBED_UNINSTALL_ROOT"] = str(root)
    if path_prefix is not None:
        env["PATH"] = f"{path_prefix}:{env.get('PATH', '')}"
    return env


def _run(root: Path, *args: str, env: dict | None = None, stdin=None) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["/bin/bash", str(SCRIPT), *args],
        env=env or _env(root),
        stdin=stdin if stdin is not None else subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=120,
    )


def _present(root: Path, rel: str) -> bool:
    p = root / rel
    return p.exists() or p.is_symlink()


def test_list_only_changes_nothing(tmp_path):
    _install(tmp_path)
    r = _run(tmp_path, "--list")
    assert r.returncode == 0
    assert "list only" in r.stdout
    assert _present(tmp_path, "usr/local/sbin/meshembed-node-pause")
    assert _present(tmp_path, "var/lib/meshembed-node/.meshembed/.env")


def test_no_yes_and_no_terminal_changes_nothing(tmp_path):
    _install(tmp_path)
    r = _run(tmp_path)  # stdin is not a terminal, no --yes
    assert r.returncode == 0
    assert "not removed" in r.stdout
    assert _present(tmp_path, "usr/local/sbin/meshembed-node-pause")
    assert _present(tmp_path, "opt/meshembed-node/.keep")


def test_yes_removes_and_a_second_run_finds_nothing(tmp_path):
    _install(tmp_path)
    r = _run(tmp_path, "--yes")
    assert r.returncode == 0, r.stdout + r.stderr
    assert not _present(tmp_path, "usr/local/sbin/meshembed-node-pause")
    assert not _present(tmp_path, "etc/systemd/system/meshembed-node.service")
    assert not _present(tmp_path, "opt/meshembed-node")
    r2 = _run(tmp_path, "--yes")
    assert r2.returncode == 0
    assert "0 removed" in r2.stdout


@pytest.mark.parametrize("answer, removed", [(b"n\n", False), (b"y\n", True)])
def test_terminal_answer_decides(tmp_path, answer, removed):
    _install(tmp_path)
    master, slave = os.openpty()
    try:
        proc = subprocess.Popen(
            ["/bin/bash", str(SCRIPT)],
            env=_env(tmp_path),
            stdin=slave,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            close_fds=True,
        )
    finally:
        os.close(slave)
    os.write(master, answer)
    out, err = proc.communicate(timeout=120)
    os.close(master)
    assert proc.returncode == 0, out + err
    assert _present(tmp_path, "usr/local/sbin/meshembed-node-pause") is not removed


def test_a_link_alone_is_listed_removed_and_then_zero(tmp_path):
    # only the link is there: nothing else of MeshEmbed on the computer
    link = tmp_path / "etc/systemd/system/multi-user.target.wants/meshembed-node.service"
    link.parent.mkdir(parents=True)
    link.symlink_to(tmp_path / "etc/systemd/system/meshembed-node.service")  # dangling target
    listed = _run(tmp_path, "--list")
    assert f"link    {link}" in listed.stdout, listed.stdout
    r = _run(tmp_path, "--yes")
    assert r.returncode == 0, r.stdout + r.stderr
    assert not (link.is_symlink() or link.exists())
    again = _run(tmp_path, "--yes")
    assert again.returncode == 0
    assert "0 removed" in again.stdout


def test_a_foreign_unit_stays(tmp_path):
    _install(tmp_path)
    _write(tmp_path / "etc/systemd/system/mesh-printer.service", "[Unit]\n")
    r = _run(tmp_path, "--yes")
    assert r.returncode == 0, r.stdout + r.stderr
    assert _present(tmp_path, "etc/systemd/system/mesh-printer.service")


def test_a_folder_that_is_a_link_is_kept_and_the_run_fails(tmp_path):
    _install(tmp_path)
    real = tmp_path / "elsewhere"
    real.mkdir()
    folder = tmp_path / "opt/meshembed-node"
    for child in folder.iterdir():
        child.unlink()
    folder.rmdir()
    folder.symlink_to(real)
    r = _run(tmp_path, "--yes")
    assert r.returncode == 1, r.stdout + r.stderr
    assert "kept (check failed)" in r.stdout
    assert folder.is_symlink()
    assert real.exists()


def test_key_goes_to_curl_on_stdin_never_in_its_arguments(tmp_path):
    _install(tmp_path)
    bin_dir = tmp_path / "fakebin"
    log = tmp_path / "curl-record"
    _fake_curl(bin_dir, '{"deregistered": true}', log)
    r = _run(tmp_path, "--yes", env=_env(tmp_path, path_prefix=bin_dir))
    assert r.returncode == 0, r.stdout + r.stderr
    argv = Path(f"{log}.argv").read_text(encoding="utf-8")
    stdin = Path(f"{log}.stdin").read_text(encoding="utf-8")
    assert KEY not in argv
    assert KEY in stdin
    assert "server: told that this machine leaves" in r.stdout
    assert KEY not in r.stdout and KEY not in r.stderr


def test_an_html_200_answer_is_not_a_yes(tmp_path):
    _install(tmp_path)
    bin_dir = tmp_path / "fakebin"
    _fake_curl(bin_dir, "<html><body>deregistered</body></html>", tmp_path / "curl-record")
    r = _run(tmp_path, "--yes", env=_env(tmp_path, path_prefix=bin_dir))
    assert "server: told that this machine leaves" not in r.stdout
    assert "the server could not be told" in r.stdout


def test_key_only_in_root_is_used_and_the_server_is_told(tmp_path):
    # the installer's root copy is the only .env here: the script must read it and tell the server with it
    _write(tmp_path / "root/.meshembed/.env", f"MESHEMBED_NODE_API_KEY={KEY}\nMESHEMBED_BACKEND={URL}\n")
    _write(tmp_path / "usr/local/sbin/meshembed-node-pause")
    bin_dir = tmp_path / "fakebin"
    log = tmp_path / "curl-record"
    _fake_curl(bin_dir, '{"deregistered": true}', log)
    r = _run(tmp_path, "--yes", env=_env(tmp_path, path_prefix=bin_dir))
    assert "server: told that this machine leaves" in r.stdout, r.stdout + r.stderr
    assert KEY in Path(f"{log}.stdin").read_text(encoding="utf-8")
    assert KEY not in Path(f"{log}.argv").read_text(encoding="utf-8")
    assert not _present(tmp_path, "root/.meshembed")
