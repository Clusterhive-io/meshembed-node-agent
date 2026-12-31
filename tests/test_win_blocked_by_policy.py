"""Pure tests: blocked_by_policy (auditor 01:51:53Z, 01:54:06Z, 01:54:13Z). The policy numbers, the start path that keeps the
error number and maps any other error to server_not_started, the word and its sentence. Run in memory: no lock needed."""
import pytest

import test_win_launch_job as TJ
from meshembed_node import win_launch_job as JOB
from meshembed_node import win_launch_words as WD

pytestmark = pytest.mark.unit


@pytest.mark.parametrize("code", [1260, 4551, 225, 226, 577])
def test_the_four_policy_numbers_are_blocked_by_policy(code):
    assert JOB.create_word(code) == "blocked_by_policy"


@pytest.mark.parametrize("code", [2, 5, None])
def test_any_other_failure_is_still_server_not_started(code):
    assert JOB.create_word(code) == "server_not_started"


class _PolicyApi(TJ.FakeApi):
    def __init__(self, code):
        super().__init__()
        self._code = code

    def create_suspended(self, cmd, env_block, container_sid):
        self.calls.append("create_suspended")
        err = OSError("CreateProcessW %d" % self._code)
        err.winerror = self._code
        raise err


@pytest.mark.parametrize("code,word", [(1260, "blocked_by_policy"), (225, "blocked_by_policy"), (2, "server_not_started")])
def test_a_refused_create_keeps_its_word_and_closes_the_job(code, word):
    api = _PolicyApi(code)
    with pytest.raises(JOB.JobRefused) as ex:
        JOB.start_in_job(api, ["server.exe"], "env", TJ.SID, TJ.MEM, TJ.CPU)
    assert ex.value.word == word
    assert "create_suspended" in api.calls


def test_the_word_and_its_sentence_are_in_the_list():
    assert "blocked_by_policy" in WD.REFUSAL_WORDS
    assert WD.POLICY_SENTENCE.startswith("Windows or a security program on this computer did not let the chat program start.")
    assert "do not switch any protection off" in WD.POLICY_SENTENCE


class _BrokenApi(TJ.FakeApi):
    def create_suspended(self, cmd, env_block, container_sid):
        self.calls.append("create_suspended")
        raise ValueError("a text that cannot be encoded")


def test_any_other_error_from_the_create_is_server_not_started_and_everything_is_closed():
    api = _BrokenApi()
    with pytest.raises(JOB.JobRefused) as ex:
        JOB.start_in_job(api, ["server.exe"], "env", TJ.SID, TJ.MEM, TJ.CPU)
    assert ex.value.word == "server_not_started"
    assert "create_suspended" in api.calls
