"""0.3.88 item 2: the Windows self-update fix (DESIGN_WIN_SELFUPDATE_PYTHONW_2026-11-21 Rev 2, WS-1..WS-6; INCIDENT_2026-11-21_PBW_SELFUPDATE).

v0.3.87's self-update on a Windows node failed at the signature-verify step: the daemon runs under pythonw.exe (GUI subsystem), PowerShell's call
operator does not wait for it and leaves $LASTEXITCODE stale, and the verify helper was deleted before pythonw opened it. The fix is in install.ps1
of the TARGET tag: (1) resolve the console twin python.exe BEFORE any call (WS-1: no sibling = a closed refusal, never continue with pythonw; WS-3:
every call site after the resolution); (2) run the one call that gates trust as a WAITED process, read its ExitCode, quote every argument (WS-4),
capture stderr (WS-5), fail closed on a null exit code, and remove the helper only after the process has exited.

HOST-INDEPENDENT source tests (the existing text-test pattern for install.ps1): Windows semantics are NOT provable in CI. The Windows proof is PB-W on
160 with the fixed tag (the log must show "verifier exit code: 0", "release signature valid" and "Installer finished rc=0"). Every check below has a
mutation control: dropping the thing it checks makes the check fail."""
import re
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

PS1 = (Path(__file__).resolve().parents[1] / "install.ps1").read_text(encoding="utf-8")
RES_END = "Self-update: the daemon runs"          # the Info line right after the resolution block


def _res_block(t: str) -> str:
    return t[t.index("function Resolve-ConsoleInterpreter"):t.index(RES_END)]


def check_resolution(t: str) -> None:
    blk = _res_block(t)
    assert 'Split-Path $Exe -Leaf) -ieq "pythonw.exe"' in blk, "pythonw.exe is recognised by name"
    assert 'Join-Path (Split-Path -Parent $Exe) "python.exe"' in blk, "the sibling is python.exe in the same directory"
    assert "Test-Path -LiteralPath $sib" in blk and 'return ""' in blk, "no sibling returns empty (the caller refuses)"
    # both branches map and both refuse with the closed word (WS-1)
    assert blk.count("Resolve-ConsoleInterpreter $") == 2, "the env branch and the parent-process branch both resolve"
    assert blk.count("console_interpreter_missing") == 2, "both branches refuse with the closed word"
    assert blk.count("throw \"console_interpreter_missing") == 2
    # the parent-process probe runs the CONSOLE interpreter, never the raw parent (pythonw)
    assert "& $parentExe" not in t and "& $env:MESHEMBED_DAEMON_PYTHON" not in t, "no call through the raw daemon interpreter"
    assert "& $consoleExe -c" in blk


def check_call_sites_after_resolution(t: str) -> None:
    """WS-3: every `& $NodePython` / `& $VerifyPython` call is reached only after the resolution block."""
    end = t.index(RES_END)
    off = 0
    for line in t.split("\n"):
        if not line.lstrip().startswith("#"):                   # a comment may quote the call operator
            for m in re.finditer(r"&\s+\$(NodePython|VerifyPython)\b", line):
                assert off + m.start() > end, f"call site at offset {off + m.start()} is before the resolution block"
        off += len(line) + 1
    assert "$NodePython = $consoleExe" in _res_block(t)


def check_verify(t: str) -> None:
    i = t.index("$vp = Start-Process")
    line = t[i:t.index("\n", i)]
    assert "-FilePath $VerifyPython" in line and "-Wait" in line and "-PassThru" in line, "a waited process"
    assert "-RedirectStandardError $verifyErr" in line, "WS-5: stderr captured"
    assert "& $VerifyPython $verifyPy" not in t, "never the bare call operator for the verify"
    # WS-4: every argument quoted by hand, the key list as ONE argument
    assert "'\"{0}\" \"{1}\" \"{2}\" \"{3}\"' -f $verifyPy, $SumsPath, $SigPath, $ReleasePubKeyHex" in t
    # the helper's existence is checked and logged BEFORE the call (the Set-Content-failed-silently alternative)
    assert t.index("verifier_helper_missing") < i
    assert t.index("Test-Path -LiteralPath $verifyPy") < i
    # the exit code: read from the process, a null is its OWN closed word, a non-int or non-zero is a failure, all before "valid"
    j = t.index("$sigRc = $vp.ExitCode")
    assert t.index("$vp.WaitForExit()") < j
    k = t.index("verifier_exit_unknown")
    m = t.index("$sigRc -isnot [int] -or $sigRc -ne 0")
    ok = t.index('Info "release signature valid"')
    assert j < k < m < ok, "exit code read, then the null check, then the int/zero check, then the success line"
    # the helper and the capture files are removed only AFTER the wait
    rm = t.index("Remove-Item $verifyPy, $verifyErr, $verifyOut")
    assert rm > i and rm > j - 1
    assert "verifier stderr" in t, "a failing verifier's stderr is logged"
    assert 'Info "verifier exit code: $sigRc"' in t and ok > t.index('Info "verifier exit code: $sigRc"')


def test_the_resolution_maps_pythonw_to_its_console_twin_and_refuses_without_one():
    check_resolution(PS1)


def test_every_call_site_is_after_the_resolution():
    check_call_sites_after_resolution(PS1)


def test_the_signature_verify_is_a_waited_process_with_a_fail_closed_exit_code():
    check_verify(PS1)


def test_the_trust_gate_is_the_only_unwaited_looking_call_left_in_the_verify_block():
    """The cryptography probe and pip call before the helper run through $VerifyPython, which is already the console interpreter."""
    assert PS1.count("$VerifyPython = $NodePython") == 1


# ---- mutation controls: each single removal must make its check fail --------------------------------------------------------
RES_MUT = [
    ("no pythonw mapping", '-ieq "pythonw.exe"', '-ieq "nothing.exe"'),
    ("sibling is not python.exe", 'Join-Path (Split-Path -Parent $Exe) "python.exe"', 'Join-Path (Split-Path -Parent $Exe) "pythonw.exe"'),
    ("no refusal word in the env branch", 'throw "console_interpreter_missing: the daemon runs $env:', 'throw "other: the daemon runs $env:'),
    ("no refusal word in the parent branch", 'throw "console_interpreter_missing: the daemon runs $parentExe', 'throw "other: the daemon runs $parentExe'),
    ("the parent probe runs the raw parent", "& $consoleExe -c", "& $parentExe -c"),
]
VER_MUT = [
    ("bare call operator again", "$vp = Start-Process -FilePath $VerifyPython", "& $VerifyPython $verifyPy $SumsPath $SigPath $ReleasePubKeyHex; $vp = Start-Process -FilePath $VerifyPython"),
    ("no -Wait", "-ArgumentList $verifyArgs -Wait -PassThru", "-ArgumentList $verifyArgs -PassThru"),
    ("arguments not quoted", "'\"{0}\" \"{1}\" \"{2}\" \"{3}\"' -f", "'{0} {1} {2} {3}' -f"),
    ("no stderr capture", "-RedirectStandardError $verifyErr", ""),
    ("no helper-exists check", "verifier_helper_missing", "x"),
    ("no null exit-code word", "verifier_exit_unknown", "x"),
    ("no int/zero check", "$sigRc -isnot [int] -or $sigRc -ne 0", "$false"),
    ("helper removed before the wait", "$vp.WaitForExit()", "Remove-Item $verifyPy"),
]


@pytest.mark.parametrize("name,old,new", RES_MUT, ids=[m[0] for m in RES_MUT])
def test_mutation_the_resolution_check_bites(name, old, new):
    assert PS1.count(old) >= 1, f"mutation anchor missing: {old!r}"
    with pytest.raises((AssertionError, ValueError)):
        check_resolution(PS1.replace(old, new, 1))


@pytest.mark.parametrize("name,old,new", VER_MUT, ids=[m[0] for m in VER_MUT])
def test_mutation_the_verify_check_bites(name, old, new):
    assert PS1.count(old) >= 1, f"mutation anchor missing: {old!r}"
    with pytest.raises((AssertionError, ValueError)):
        check_verify(PS1.replace(old, new, 1))


def test_mutation_a_call_before_the_resolution_is_caught():
    bad = PS1.replace("function Resolve-ConsoleInterpreter", "& $NodePython -c 'x'\nfunction Resolve-ConsoleInterpreter", 1)
    with pytest.raises((AssertionError, ValueError)):
        check_call_sites_after_resolution(bad)
