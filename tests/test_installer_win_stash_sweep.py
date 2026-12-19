"""WIN-STASH-RECUR (developer3, design for-docs/developer3/DESIGN_WIN_STASH_RECUR_2026-12-16.md, sha256 15235e062a0b...).

The OTA restart helper's sweep of pip's '~lama_cpp' stash was silent (SilentlyContinue, no output), so a failed delete
left no trace (MINIPC 0.3.91, 2026-12-16). The helper now runs IN MEMORY (-Command, body in an environment variable: no
file, no -File, no -ExecutionPolicy), logs its steps to ota-restart.log, and retries the sweep in a bounded loop.
Static pins on install.ps1 text (no Windows host in CI); the live proof is the 0.3.92 Windows canary.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

AGENT = Path(__file__).resolve().parents[1]
INSTALLER = AGENT / "install.ps1"
FIELDS = ("__LOG__", "__SITE__", "__PATTERN__", "__TASK__")


def _text() -> str:
    return INSTALLER.read_text(encoding="utf-8", errors="replace")


def _block() -> str:
    src = _text()
    start = src.index("WIN-STASH-RECUR (developer3")
    return src[start:src.index('Ok "Auto-update: daemon will restart', start)]


def _helper_body() -> str:
    b = _block()
    return b[b.index("$helperBody = @'") + len("$helperBody = @'"):].split("\n'@", 1)[0]


def _pattern() -> str:
    m = re.search(r"^\$RuntimeStashPattern = '([^']+)'", _text(), re.M)
    assert m, "RuntimeStashPattern not found"
    return m.group(1)


def test_helper_runs_in_memory_with_no_file_no_bypass():
    block = _block()
    assert "MESHEMBED_OTA_HELPER" in block and "-Command" in block
    launch = next(l for l in block.splitlines() if "Start-Process powershell" in l)   # code only, not the comments
    assert "-ExecutionPolicy" not in launch and "'-File'" not in launch and "ota-restart.ps1" not in block
    assert "Remove-Item Env:\\MESHEMBED_OTA_HELPER" in block   # the body does not outlive the launch


def test_helper_logs_steps_and_is_not_silent():
    body = _helper_body()
    assert "Add-Content" in body and "ota-restart: sweep end" in body
    assert "Remove-Item -Recurse -Force -ErrorAction SilentlyContinue" not in body


def test_helper_retries_the_sweep_in_a_bounded_loop():
    body = _helper_body()
    assert re.search(r"for \(\$try = 1; \$try -le 5; \$try\+\+\)", body)
    assert "Start-Sleep -Seconds 3" in body
    assert "sweep try $try removed" in body and "still there" in body


def test_missing_site_packages_writes_its_own_line():
    body = _helper_body()
    assert "sweep skipped, site-packages not found" in body and "exit 0" in body


def test_log_lines_carry_no_exception_message():
    body = _helper_body()
    assert "GetType().Name" in body and "$_.Exception.Message" not in body


@pytest.mark.parametrize("field", FIELDS)
def test_every_template_field_is_escaped_at_render(field):
    # auditor 17:28:59Z: __LOG__ (the user name is in the path), __TASK__, __PATTERN__ as well as __SITE__
    assert f".Replace('{field}', " in _block()
    assert f"'{field}'" in _helper_body()


def _render(values: dict) -> str:
    """The same replacement the installer does, in Python: each value's ' doubled, as PowerShell would read it."""
    body = _helper_body()
    for k, v in values.items():
        body = body.replace(k, v.replace("'", "''"))
    return body


def test_render_with_apostrophes_keeps_each_assignment_one_quoted_string():
    vals = {"__LOG__": r"C:\Users\O'Brien\.meshembed\ota-restart.log",
            "__SITE__": r"C:\Users\O'Brien\AppData\Local\Programs\Python\Lib\site-packages",
            "__PATTERN__": _pattern(),
            "__TASK__": "MeshEmbed O'Node"}
    out = _render(vals)
    for name, prefix in (("log", "$log = '"), ("site", "$site = '"), ("pattern", "$pattern = '"), ("task", "$task = '")):
        line = next(l for l in out.splitlines() if l.startswith(prefix))
        # one quoted literal: opening ', then (doubled-quote-or-anything)*, then a closing ' at the end of the line
        assert re.fullmatch(r"\$\w+ = '(?:[^']|'')*'", line), line
    assert "O''Brien" in out and "MeshEmbed O''Node" in out


def test_stash_names_match_the_pattern():
    p = _pattern()
    for name in ["~lama_cpp", "~lama_cpp_python-0.3.91.dist-info", "~~ama_cpp"]:
        assert re.match(p, name, re.IGNORECASE)
    for name in ["llama_cpp", "llama_cpp_python-0.3.91.dist-info", "~lama_cpp.old", "numpy"]:
        assert not re.match(p, name, re.IGNORECASE)
