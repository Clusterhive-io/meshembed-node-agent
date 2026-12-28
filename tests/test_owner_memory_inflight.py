"""OWNER-MEM, the request in flight at level 2 (auditor-3 10:19:36Z; developer 2026-12-27): a chat plan that answers when the
owner's memory gate comes on is stopped with its reason, and its plan is no longer active. The batch piece in hand is covered
by test_owner_memory_batch.py (a model in use is skipped, then released). Tick is not called here: it prunes the staging folder
of the real home."""
import json

import pytest

from meshembed_node import serve_duty as SDY

pytestmark = pytest.mark.unit


def test_a_level_two_gate_stops_the_chat_unit_with_its_reason(tmp_path):
    state = {"gate": "owner_memory"}
    d = SDY.ServeDuty("node-a", lambda *a: (204, None), gate=lambda: state["gate"], paused=lambda: False,
                      stage=lambda sha: True, model_id_for=lambda sha: "meshembed/chat-model",
                      request=tmp_path / "req", clock=lambda: 0.0, health=lambda: True, trusted=None,
                      serve_once=lambda *a, **k: "served", running_plan=lambda: "p-chat")
    d._active = {"plan": {"plan_id": "p-chat", "expires_at": 10 ** 10, "model_sha": "sha-chat"},
                 "model_id": "meshembed/chat-model", "model_sha": "sha-chat"}
    assert d._blocked() == "owner_memory", "the gate's word reaches the duty"
    d._stop(d._blocked())
    body = json.loads((tmp_path / "req").read_text())
    assert body == {"action": "stop", "reason": "owner_memory"}, "the unit is asked to stop with the reason"
    assert d._active is None, "the plan is no longer active: it is not restarted by this duty"
    assert d.loading_plan() is None, "a stopped plan is not loading"


def test_a_chat_answer_in_progress_is_finished_and_reported_then_the_next_cycle_stops(tmp_path, monkeypatch):
    """auditor-3 10:30:43Z: the real serve_once. The owner's gate comes on while the answer is being made: the answer is
    posted once, whole; the next cycle stops with the reason; no further job is fetched."""
    from meshembed_node import serve_client as SC
    state = {"gate": None}
    posts = []

    def fake_forward(body, sock=None, timeout=None, **_kw):   # **_kw: serve_once passes an opener too (developer2 2026-12-27)
        state["gate"] = "owner_memory"                 # the gate comes on while the answer is made
        return True, {"choices": [{"message": {"content": "whole answer"}, "finish_reason": "stop"}],
                      "usage": {"prompt_tokens": 3, "completion_tokens": 2}}
    monkeypatch.setattr(SC, "forward", fake_forward)

    def fake_post(path, payload, timeout):
        posts.append((path, payload))
        if path == "/nodes/serve/next":
            return 200, {"req_id": "r-1", "body": {"messages": [{"role": "user", "content": "hi"}]}}
        return 200, {}

    def decide():
        return (state["gate"] is None), (state["gate"] or "ok")

    serving = {"running": True}
    stop = tmp_path / "stop"
    first = SC.serve_once(fake_post, "node-a", ["meshembed/chat-model"], decide=decide,
                          sock=tmp_path / "x.sock", stop_path=stop, serving=serving)
    assert first == "served"
    results = [p for p in posts if p[0] == "/nodes/serve/result"]
    assert len(results) == 1, "the answer is posted once"
    assert results[0][1]["ok"] is True and results[0][1]["completion"]["choices"][0]["message"]["content"] == "whole answer"

    second = SC.serve_once(fake_post, "node-a", ["meshembed/chat-model"], decide=decide,
                           sock=tmp_path / "x.sock", stop_path=stop, serving=serving)
    assert second == "yield:owner_memory", "the next cycle stops with the gate's reason"
    assert [p for p in posts if p[0] == "/nodes/serve/next"] == [posts[0]], "no further job is fetched"
    assert stop.exists() and b"owner_memory" in stop.read_bytes(), "the stop request carries the reason"
