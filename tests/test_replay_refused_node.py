"""REPLAY-READS-AS-REFUSED, the node half (developer, 2026-12-26; auditor-3 00:43:30Z). The launcher's refusal word
plan_replayed for THIS plan is reported as refused:plan_replayed (not refused:other), so the backend can give it its own end
word. Pure: no launcher, no database."""
import pytest

from meshembed_node import serve_duty as SDY

pytestmark = pytest.mark.unit
NOW = 1_700_000_000


def test_a_replayed_refusal_is_reported_as_refused_plan_replayed():
    res = {"result": "refused:plan_replayed", "at": NOW, "plan_id": "sv-1"}
    assert SDY.refusal_of(res, "sv-1") == ("refused:plan_replayed", NOW)


def test_a_replayed_refusal_of_another_plan_is_not_reported():
    res = {"result": "refused:plan_replayed", "at": NOW, "plan_id": "sv-2"}
    assert SDY.refusal_of(res, "sv-1") is None


def test_an_unknown_word_is_still_other():
    res = {"result": "refused:some_new_word", "at": NOW, "plan_id": "sv-1"}
    assert SDY.refusal_of(res, "sv-1") == ("refused:other", NOW)
