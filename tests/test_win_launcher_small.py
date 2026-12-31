import pytest
"""The small joins of the launcher (auditor-3 02:06:22Z, 5 and 7): stop keeping for a handle, the question on its own keeper,
and the renewal check on the five plan fields. Pure; run in memory."""
from meshembed_node import win_launch_watch as WT
from meshembed_node import win_launcher as L

pytestmark = pytest.mark.unit


def _handle(keeper):
    return L.StartHandle(job=1, process=None, files=[], pipe_end=None, reader=None, keeper=keeper)


def test_stop_keeping_of_lets_only_that_handles_output_go():
    mine, other = WT.OutputKeeper(), WT.OutputKeeper()
    L.stop_keeping_of(_handle(mine))
    assert mine.keeping is False and other.keeping is True


def test_the_question_is_asked_of_that_handles_own_keeper():
    keeper = WT.OutputKeeper()
    h = _handle(keeper)
    assert L.question_of(h) == WT.may_send_question(keeper)


def test_the_renewal_is_the_same_only_on_the_five_plan_fields():
    cur = {"node_id": "n", "model_sha": "m", "draft_sha": None, "ctx": 4096, "slots": 1, "plan_id": "p1", "nonce": "x"}
    new = dict(cur, plan_id="p2", nonce="y")                     # the id and the nonce may differ on a renewal
    assert L.renew_same(new, cur) is True
    assert L.renew_same(dict(cur, ctx=8192), cur) is False
    assert L.renew_same(dict(cur, draft_sha="d" * 64), cur) is False
