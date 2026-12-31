"""WIN-APP-GUARD, the installer's part (auditor 01:59:28Z, 02:04:06Z, 02:04:09Z): Smart App Control is read, and said, and never
written. An update of a member that works is never stopped (one line). The PowerShell runs on a Windows row
(tests/Test-AppControlWord.ps1); here the source is checked: the key, the reading, the words, the sentences, the place in the
order, and that nothing writes the value."""
import re
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit      # the test-marks rule: every node-agent test file has a mark (CI run 52809945962)

ROOT = Path(__file__).resolve().parents[1]
PS1 = (ROOT / "install.ps1").read_text(encoding="utf-8")


def _body(name):
    m = re.search(r"function " + re.escape(name) + r"\b[^{]*\{(.*?)\n\}", PS1, re.S)
    assert m, f"install.ps1 defines {name}"
    return m.group(1)


def test_the_value_is_read_from_the_key_the_app_control_documentation_names():
    assert "$SAC_POLICY_KEY   = 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\CI\\Policy'" in PS1
    assert "$SAC_POLICY_VALUE = 'VerifiedAndReputablePolicyState'" in PS1


def test_the_read_refuses_to_swallow_errors_and_tells_missing_from_unreadable():
    body = _body("Read-AppControlRaw")
    assert "-ErrorAction Stop" in body
    assert "-ErrorAction SilentlyContinue" not in body
    assert "catch [System.Management.Automation.ItemNotFoundException]" in body
    assert "catch [System.Management.Automation.PSArgumentException]" in body
    assert "return 'error'" in body                              # everything else: unreadable


def test_the_words_are_none_off_on_trying_unknown():
    body = _body("Get-AppControlWord")
    assert "if ($null -eq $raw) { return 'none' }" in body        # not there: none, silent
    assert "if (($raw -is [string]) -and ($raw -eq 'error')) { return 'unknown' }" in body
    assert "0 { return 'off' }" in body
    assert "1 { return 'on' }" in body
    assert "2 { return 'trying' }" in body
    assert "default { return 'unknown' }" in body


def test_on_stops_a_fresh_install_and_only_says_so_on_an_update():
    body = _body("Invoke-AppControlCheck")
    assert "Invoke-AppControlCheck([bool]$isUpdate)" in PS1 or "function Invoke-AppControlCheck([bool]$isUpdate)" in PS1
    assert "if ($isUpdate) {" in body
    assert "Smart App Control is switched on. This computer works today; if it stops after an update, this may be why." in body
    assert body.count("FailWithDiagnostic") == 1                 # the one place that stops: a fresh installation
    assert "It blocks parts of MeshEmbed today, so this computer cannot join yet. Nothing was installed." in body
    assert "Please do not switch the protection off for us." in body


def test_trying_and_unknown_go_on_with_a_line():
    body = _body("Invoke-AppControlCheck")
    assert "Windows is still deciding whether to switch Smart App Control on." in body
    assert "may stop working for MeshEmbed." in body
    assert "The Smart App Control state could not be read; going on." in body


def test_the_check_comes_after_the_upgrade_question_and_before_the_token_and_any_download():
    call = PS1.index("\nInvoke-AppControlCheck -isUpdate $UpgradeOnly")
    upgrade = PS1.index("Upgrade detection FIRST")
    token = PS1.index("# Token format")
    healthz = PS1.index("/healthz")
    assert upgrade < call < token < healthz


def test_the_installer_never_writes_the_value():
    for verb in ("Set-ItemProperty", "New-ItemProperty", "Remove-ItemProperty", "Clear-ItemProperty", "reg add", "reg delete"):
        for line in PS1.splitlines():
            if verb.lower() in line.lower():
                assert "CI\\Policy" not in line and "VerifiedAndReputablePolicyState" not in line, line


def test_the_one_word_is_kept_for_the_machines_report():
    assert "$script:AppControlWord = 'unknown'" in PS1
    assert "$script:AppControlWord = Get-AppControlWord (Read-AppControlRaw)" in PS1


def test_the_windows_row_script_exists_and_reads_the_installers_own_function():
    row = (ROOT / "tests" / "Test-AppControlWord.ps1").read_text(encoding="utf-8")
    assert "function Get-AppControlWord" in PS1
    assert "'^function Get-AppControlWord" in row or "function Get-AppControlWord" in row
    assert "Invoke-Expression $m.Value" in row
