"""The launcher's closed word lists (win_launch_words.py) stand in the list: every word the launcher's exceptions,
the duty's stop calls, the gate and the Linux refusal table can send. Read from the source, pure, any machine."""
import re
from pathlib import Path

import pytest

from meshembed_node import win_launch_words as WD
from meshembed_node import win_launch_worker as W
from meshembed_node.win_launch_env import EnvironmentNotClean

pytestmark = pytest.mark.unit

PKG = Path(__file__).resolve().parents[1] / "meshembed_node"


def _src(name):
    return (PKG / name).read_text(encoding="utf-8")


def test_every_word_the_job_refusals_send_stands_in_the_refusal_list():
    words = set(re.findall(r'JobRefused\(\s*"([a-z_]+)"', _src("win_launch_job.py")))
    assert words, "the scan finds the job words"
    assert words <= WD.REFUSAL_WORDS, sorted(words - WD.REFUSAL_WORDS)


def test_every_word_the_rights_refusals_send_stands_in_the_refusal_list():
    rights = _src("win_launch_rights.py")
    words = set(re.findall(r'^WORD_[A-Z_]+ = "([a-z_]+)"', rights, re.M))
    words |= set(re.findall(r'RightsRefused\(\s*"([a-z_]+)"', rights))
    assert {"rights_not_set", "rights_not_removed"} <= words
    assert words <= WD.REFUSAL_WORDS, sorted(words - WD.REFUSAL_WORDS)


def test_the_environment_refusal_has_its_word_and_the_worker_shows_it_as_that_word():
    assert EnvironmentNotClean.word in WD.REFUSAL_WORDS
    assert W._refusal_word(EnvironmentNotClean("environment_not_clean: x")) == "environment_not_clean"


def test_every_stop_word_the_duty_sends_stands_in_the_stop_list():
    duty = _src("serve_duty.py")
    words = set(re.findall(r'_stop\("([a-z_]+)"\)', duty)) | set(re.findall(r'platform\.stop\("([a-z_]+)"\)', duty))
    assert {"model_not_ticked", "plan_revoked", "plan_expired", "unit_plan_mismatch", "shutdown",
            "stopping_leftover"} <= words
    assert words <= WD.STOP_WORDS, sorted(words - WD.STOP_WORDS)


def test_every_gate_word_the_daemon_can_send_stands_in_the_stop_list_and_the_gate_list():
    worker = _src("worker.py")
    block = re.search(r"^GATE_REASONS = \((.*?)\)", worker, re.M | re.S).group(1)
    gate = set(re.findall(r'"([a-z_]+)"', block))
    assert gate, "the gate words are read from the daemon"
    assert gate <= WD.GATE_WORDS, sorted(gate - WD.GATE_WORDS)
    assert gate <= WD.STOP_WORDS, sorted(gate - WD.STOP_WORDS)
    assert {"paused", "gate_unknown", "owner_memory"} <= WD.STOP_WORDS


def test_every_key_of_the_linux_refusal_table_stands_in_the_refusal_list():
    duty = _src("serve_duty.py")
    block = re.search(r"REFUSAL_REASONS: Dict\[str, str\] = \{(.*?)\n\}", duty, re.S).group(1)
    keys = set(re.findall(r'"([a-z_]+)":\s*"', block))
    assert {"plan_replayed", "model_sha_mismatch"} <= keys
    assert keys <= WD.REFUSAL_WORDS, sorted(keys - WD.REFUSAL_WORDS)


def test_the_worker_shows_plan_replayed_for_a_used_number_as_the_linux_duty_knows_it():
    assert "plan_replayed" in WD.REFUSAL_WORDS and "plan_already_used" not in WD.REFUSAL_WORDS


def test_every_word_the_split_plan_check_can_send_stands_in_the_refusal_list():
    src = (PKG / "split_plan_verify.py").read_text(encoding="utf-8")
    words = set(re.findall(r'PlanRejected\("([a-z_]+)"\)', src))
    assert {"plan_key_not_trusted", "plan_signature_invalid"} <= words
    assert words <= WD.REFUSAL_WORDS, sorted(words - WD.REFUSAL_WORDS)
