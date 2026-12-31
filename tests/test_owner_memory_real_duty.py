"""OWNER-MEM, the real serve duty with its gate wired as in worker.py (developer, 2026-12-26; auditor-3 17:51:48Z, point 6):
the duty is the production class (serve_duty.ServeDuty), its gate says owner_memory only at level 2 (owner_memory_duty.gated()),
the way worker.py wires it. Passes when: the embeddings let go and the room is back = the chat plan is still alive after a
read; level 2 = the duty stops the plan with the word owner_memory (its own stop, no stop of ours)."""
import pytest

from meshembed_node import owner_memory_duty as omd
from meshembed_node import serve_duty as SDY

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _reset():
    omd._level2["on"] = False
    omd._state.update({"acting": False, "rule": None, "rule_reserve": None, "last_pswpout": None})
    yield
    omd._level2["on"] = False
    omd._state.update({"acting": False, "rule": None, "rule_reserve": None, "last_pswpout": None})


def _duty(tmp_path, clock_val):
    req = tmp_path / "serve-request.json"

    def gate():                                       # the wiring of worker.py: the owner's word only at level 2
        return "owner_memory" if omd.gated() else None

    def serve_once(post, node_id, models, *, decide, sock, stop_path, serving, **_kw):
        ok, why = decide()
        if not ok:
            SDY.SC.request_stop(why, stop_path)
            serving["running"] = False
            return f"yield:{why}"
        return "served"

    d = SDY.ServeDuty("node-a", lambda *a: (204, None), gate=gate, paused=lambda: False,
                      stage=lambda sha: True, model_id_for=lambda sha: "meshembed/chat-model",
                      request=req, clock=lambda: clock_val[0], health=lambda: True,
                      trusted=None, serve_once=serve_once, running_plan=lambda: "p-chat")
    d._active = {"plan": {"plan_id": "p-chat", "expires_at": 10 ** 10}, "model_id": "meshembed/chat-model",
                 "model_sha": "sha-chat"}
    d._serving["running"] = True
    return d, req


def test_embeddings_enough_the_chat_plan_is_still_alive_after_the_read(tmp_path):
    clock = [0.0]
    d, req = _duty(tmp_path, clock)
    omd._state["acting"] = True                      # the act is on (level 1: the embeddings are let go)
    omd._level2["on"] = False                        # not level 2: the embeddings were enough
    res = d.tick()
    assert not res.startswith("stopped:"), res
    assert d._active is not None, "the chat plan was taken down by an act whose embeddings had given back enough"
    assert not req.exists() or "owner_memory" not in req.read_text(encoding="utf-8")


def test_level_two_the_duty_stops_the_plan_with_owner_memory(tmp_path):
    clock = [0.0]
    d, req = _duty(tmp_path, clock)
    omd._level2["on"] = True                         # level 2: still under three quarters after the release
    res = d.tick()
    assert res == "stopped:owner_memory", res
    assert d._active is None
    assert req.exists() and "owner_memory" in req.read_text(encoding="utf-8"), "the stop request names the word"
