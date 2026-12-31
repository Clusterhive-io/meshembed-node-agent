"""Every test file of node-agent/tests carries a mark, unit or integration, so that CI's selection runs it (NODE-TESTS-UNMARKED).
The list of exceptions is empty: a file without a mark fails here."""
import pathlib

import pytest

pytestmark = pytest.mark.unit

HERE = pathlib.Path(__file__).resolve().parent
MARKS = ("pytest.mark.unit", "pytest.mark.integration", "pytestmark")


def test_every_test_file_of_node_agent_has_a_mark():
    unmarked = sorted(p.name for p in HERE.glob("test_*.py")
                      if not any(m in p.read_text(encoding="utf-8", errors="replace") for m in MARKS))
    assert not unmarked, f"these test files have neither unit nor integration: {unmarked}"
