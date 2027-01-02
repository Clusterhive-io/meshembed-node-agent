"""Static guard for the Windows runtime helpers inside install.ps1 (developer2, 2026-12-31; auditor MAIN 19:42:51Z).

The functions run only on Windows (PowerShell), so their behaviour is tested on the Windows runner. Here, on every
push: the helpers stand INSIDE install.ps1 (one file on the computer), between the marker lines, once; the registration
answer is read with PSObject.Properties under strict mode; the downloaded file is never started from TEMP directly."""
from __future__ import annotations

from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

INSTALL = Path(__file__).resolve().parents[1] / "install.ps1"
BEGIN = "# --- BEGIN WINDOWS RUNTIME HELPERS"
END = "# --- END WINDOWS RUNTIME HELPERS ---"


def _text() -> str:
    return INSTALL.read_text(encoding="utf-8")


def test_the_helpers_are_inside_install_ps1_once():
    s = _text()
    assert s.count(BEGIN) == 1 and s.count(END) == 1
    assert s.index(BEGIN) < s.index(END)


@pytest.mark.parametrize("name", ["Test-VcRuntimePresent", "Test-IsAdministrator", "New-AdminsOnlyFolder",
                                  "Install-VcRuntime", "Get-VcRuntimeSentence", "Read-RegisterAnswer"])
def test_each_helper_is_defined_between_the_markers(name):
    s = _text()
    block = s[s.index(BEGIN):s.index(END)]
    assert f"function {name}" in block


def test_no_second_copy_of_the_helpers_in_packaging():
    assert not (Path(__file__).resolve().parents[1] / "packaging" / "windows" / "installer_helpers.ps1").exists()


def test_the_answer_is_read_with_properties_under_strict_mode():
    block = _text()[_text().index(BEGIN):_text().index(END)]
    assert "PSObject.Properties['already_enrolled']" in block
    assert "PSObject.Properties['api_key']" in block


def test_the_downloaded_file_is_started_only_from_the_admins_only_folder():
    block = _text()[_text().index(BEGIN):_text().index(END)]
    assert "New-AdminsOnlyFolder" in block and "Join-Path $dir 'vc_redist.x64.exe'" in block
    assert "Join-Path $env:TEMP 'vc_redist" not in block


def test_the_signature_test_names_microsoft_corporation_exactly():
    block = _text()[_text().index(BEGIN):_text().index(END)]
    assert "(^|, )O=Microsoft Corporation(,|$)" in block


# --- the wiring into the flow (developer2, 2026-12-31): the order of the steps, checked as text -----------------

def _flow() -> str:
    """The installer's flow: the text without the helper block (the self-check comes before the block, Step 5 after it)."""
    s = _text()
    return s[:s.index(BEGIN)] + s[s.index(END) + len(END):]


def test_the_runtime_is_brought_before_the_self_check_on_windows():
    flow = _flow()
    assert flow.index('Step "Windows runtime for torch"') < flow.index("-I -m meshembed_node selfcheck")
    assert "$env:OS -eq 'Windows_NT'" in flow


def test_a_torch_failure_retries_the_runtime_once_then_checks_again():
    flow = _flow()
    assert "-match 'torch_not_loadable'" in flow
    assert flow.count("Install-VcRuntime") == 2   # the first bring, and the one retry


def test_the_register_answer_is_read_by_read_register_answer_only():
    flow = _flow()
    assert "Read-RegisterAnswer -StdoutText" in flow
    assert "$registerJson | ConvertFrom-Json" not in flow


def test_an_already_enrolled_answer_keeps_the_credentials_on_disk():
    flow = _flow()
    assert "if ($ans.already) {" in flow and "$skipRegister = $true" in flow


def test_a_bad_answer_gives_the_true_sentence_and_registers_nothing_twice():
    flow = _flow()
    assert "This computer may have been registered" in flow
    assert "remove the new row under Machines" in flow


# --- the six points of auditor MAIN 19:52:56Z (developer2, 2026-12-31): tests first --------------------------------
INSTALL_TEXT = INSTALL.read_text(encoding="utf-8")


def test_point1_the_helpers_are_defined_before_their_first_call():
    first_call = INSTALL_TEXT.index("= Install-VcRuntime")
    assert INSTALL_TEXT.index(BEGIN) < first_call
    assert INSTALL_TEXT.index("function Info") < INSTALL_TEXT.index(BEGIN)


def test_point2_the_unreadable_answer_gives_the_true_sentence_and_no_saved_answer():
    assert "register-answer.json" not in INSTALL_TEXT
    assert "--answer-file" not in INSTALL_TEXT
    assert "your invitation is still good" not in INSTALL_TEXT
    assert "remove the new row under Machines" in INSTALL_TEXT


def test_no_saved_answer_is_read_or_written_in_this_release():
    flow = _flow()
    assert "$savedAnswer" not in flow and "$answerFile" not in flow and "$answerDir" not in flow


def test_point3_the_second_try_skips_the_look():
    assert "param([switch]$SkipLook)" in INSTALL_TEXT
    assert "$SkipLook" in INSTALL_TEXT
    assert "Install-VcRuntime -SkipLook" in INSTALL_TEXT


def test_point4_exit_3010_gets_its_own_sentence():
    assert "Restart the computer and run this command again." in INSTALL_TEXT
    assert "needs_restart" in _flow()


def test_point5_the_download_folder_is_a_new_random_folder_straight_in_programdata_not_temp():
    block = INSTALL_TEXT[INSTALL_TEXT.index(BEGIN):INSTALL_TEXT.index(END)]
    assert "Join-Path $env:TEMP $name" not in block
    assert "Join-Path $env:ProgramData $name" in block
    assert "Set-AdminsOnlyAcl $dir" in block


def test_new_folder_is_checked_empty_after_its_rights_are_set_and_refused_if_not():
    # auditor bis (peer, 12:2x Z): between New-Item and the ACL the folder is open; check it empty after the rights are set
    block = INSTALL_TEXT[INSTALL_TEXT.index(BEGIN):INSTALL_TEXT.index(END)]
    i = block.index("Set-AdminsOnlyAcl $dir")
    after = block[i:i + 400]
    assert "Get-ChildItem -LiteralPath $dir -Force" in after
    assert "throw" in after


def test_hole_no_shared_base_folder_another_account_could_own_before_us():
    # auditor MAIN 22:06:42Z: a base made by another account first would keep that account as owner;
    # so no base folder at all, and the random folder is made straight in ProgramData
    block = INSTALL_TEXT[INSTALL_TEXT.index(BEGIN):INSTALL_TEXT.index(END)]
    assert "MeshEmbed-setup" not in block
    assert "$base" not in block


def test_point2_rights_of_programdata_meshembed_are_never_changed():
    # the owner's pause mark lives in ProgramData\MeshEmbed; no ACL call may name that folder
    block = INSTALL_TEXT[INSTALL_TEXT.index(BEGIN):INSTALL_TEXT.index(END)]
    assert "Join-Path $env:ProgramData 'MeshEmbed')" not in block
    assert "MeshEmbed-setup" not in block


def test_point6_the_step_count_is_ten():
    assert "$TOTAL_STEPS = 10" in INSTALL_TEXT
