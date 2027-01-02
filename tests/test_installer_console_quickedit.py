"""INSTALLER-FREEZES-ON-A-CLICK (auditor MAIN 2027-01-01 14:25:31Z point 2): Windows' own console stops every program in its
window as soon as somebody clicks into it (QuickEdit). The installer switches QuickEdit off for its own window while it runs,
restores it at the end and on the failure path, and says in its first lines what to press. Red first."""
import re
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
TEXT = (ROOT / "install.ps1").read_text(encoding="utf-8")


def test_the_helpers_switch_quickedit_off_and_keep_the_old_mode():
    assert "SetConsoleMode" in TEXT and "GetConsoleMode" in TEXT
    assert "0x40" in TEXT and "0x80" in TEXT            # ENABLE_QUICK_EDIT_MODE off, ENABLE_EXTENDED_FLAGS on
    assert "function Disable-InstallerQuickEdit" in TEXT
    assert "function Restore-InstallerQuickEdit" in TEXT
    helpers = TEXT[TEXT.index("BEGIN WINDOWS RUNTIME HELPERS"):TEXT.index("END WINDOWS RUNTIME HELPERS")]
    assert "function Disable-InstallerQuickEdit" in helpers   # inside the marked helper block, where the other guards look


def test_quickedit_is_switched_off_after_the_banner_and_before_the_first_step():
    banner = TEXT.index("installer v2 (")
    off = TEXT.index("Disable-InstallerQuickEdit\n", banner)
    first_step = TEXT.index('Step "Pre-flight checks"')
    assert banner < off < first_step


def test_quickedit_is_put_back_on_the_failure_path_and_at_the_end():
    failure = TEXT[TEXT.index("function FailWithDiagnostic"):TEXT.index("function FailWithDiagnostic") + 2000]
    assert "Restore-InstallerQuickEdit" in failure
    end = TEXT.index("if ($transcriptStarted) { try { Stop-Transcript | Out-Null } catch {} }\nif (-not (Hide-LogSecrets")
    assert "Restore-InstallerQuickEdit" in TEXT[end - 1200:end]


def test_the_first_lines_say_what_to_press_if_nothing_moves():
    banner = TEXT.index("installer v2 (")
    assert "If nothing moves, press Esc in this window." in TEXT[banner - 200:banner + 900]
