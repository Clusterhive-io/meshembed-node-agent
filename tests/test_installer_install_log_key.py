"""INSTALL-LOG-KEY (auditor MAIN 2026-12-27T03:23:00Z; developer): the Windows installer must not print the machine's key
or a whole server answer into the log it asks people to mail. Static checks of install.ps1's text; the run of a failed install
on Windows is in the Windows job of the CI (not run here)."""
import pathlib
import re

import pytest

pytestmark = pytest.mark.unit

INSTALLER = pathlib.Path(__file__).resolve().parents[1] / "install.ps1"


@pytest.fixture(scope="module")
def ps1():
    return INSTALLER.read_text(encoding="utf-8")


def test_the_failure_printer_does_not_walk_every_state_field(ps1):
    assert "foreach ($k in $script:state.Keys)" not in ps1, "the state is printed as a fixed list, never whole"


def test_the_key_is_printed_only_as_set_or_not_set(ps1):
    assert 'Write-Host ("    api_key = " + $(if ($script:state.api_key) { "set" } else { "not set" }))' in ps1


def test_no_whole_server_answer_is_printed(ps1):
    assert "Full response" not in ps1
    for line in ps1.splitlines():
        if "FailWithDiagnostic" not in line:
            continue
        # the only uses of the answer in a message are its length and its emptiness test
        rest = line.replace("if ($registerJson)", "").replace("$registerJson.Length", "")
        assert "$registerJson" not in rest, f"a message may not carry the answer: {line.strip()[:120]}"


def test_the_invite_token_is_not_echoed(ps1):
    assert "Got: '$InviteToken'" not in ps1


def test_the_log_is_masked_after_the_stop_at_both_exits(ps1):
    assert "function Hide-LogSecrets" in ps1
    assert "$logClean = Hide-LogSecrets -Values @($InviteToken, $ApiKey)" in ps1, "the failure exit masks the log"
    assert ps1.count("Hide-LogSecrets -Values @($InviteToken, $ApiKey)") == 2, "the success exit masks the log too"


def test_a_failed_mask_says_do_not_send_it_and_the_send_step_waits_for_the_mask(ps1):
    assert "The log could not be cleaned. Do not send it." in ps1
    fail_fn = ps1[ps1.index("function FailWithDiagnostic"):]
    fail_fn = fail_fn[:fail_fn.index("\n}\n")]
    assert fail_fn.index("$logClean = Hide-LogSecrets") < fail_fn.index("Send the full transcript"), \
        "the send step is printed only after the mask has run"


def test_an_error_nobody_caught_ends_through_the_printer(ps1):
    assert "\ntrap {" in ps1
    assert "FailWithDiagnostic (\"unexpected error: \" + $_.Exception.Message)" in ps1
    assert "$script:inTrap" in ps1, "a second error inside the printer ends once, without a loop"


def test_the_mask_covers_the_whole_file_by_shape(ps1):
    assert "[regex]::Replace($text, '[a-f0-9]{64}', '***')" in ps1
