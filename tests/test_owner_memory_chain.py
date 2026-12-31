"""OWNER-MEM, the whole chain (developer, 2026-12-26; auditor-3 18:27:44Z, point 1): the production serve duty, its gate
the real worker._gate_reason (the rules of the worker, with the owner's limits absent), the flags set by the duty's own
tick with a false reader (no hand-set flags). Passes when: an act whose embeddings give enough back keeps the chat alive
through a minute of reads; an act that does not give enough back gives the owner_memory word once, and the duty stops."""
import pytest

from meshembed_node import owner_memory_duty as omd
from meshembed_node import serve_duty as SDY
from meshembed_node import worker

pytestmark = pytest.mark.unit


class _FakeEnc:
    def __init__(self):
        self._size_by_model = {"a": 470 * 1024 * 1024}
        self.released = []

    def release_unused(self, reason):
        self.released.append(reason)
        return True


@pytest.fixture(autouse=True)
def _reset():
    def clear():
        with omd._lock:
            omd._state.update({"acting": False, "rule": None, "rule_reserve": None, "last_pswpout": None, "run": 0})
        omd._level2["on"] = False
        omd._bound["duty"] = None
        omd._bound["encoder"] = None
    clear()
    yield
    clear()


def _duty(tmp_path, now):
    req = tmp_path / "serve-request.json"

    def serve_once(post, node_id, models, *, decide, sock, stop_path, serving, **_kw):
        ok, why = decide()
        if not ok:
            SDY.SC.request_stop(why, stop_path)
            serving["running"] = False
            return f"yield:{why}"
        return "served"

    d = SDY.ServeDuty("node-a", lambda *a: (204, None), gate=lambda: worker._gate_reason(None),
                      paused=lambda: False, stage=lambda sha: True, model_id_for=lambda sha: "meshembed/chat-model",
                      request=req, clock=lambda: now[0], health=lambda: True, trusted=None,
                      serve_once=serve_once,
                      running_plan=lambda: None if d._active is None else "p-chat")   # the launcher stops what is stopped
    d._active = {"plan": {"plan_id": "p-chat", "expires_at": 10 ** 10}, "model_id": "meshembed/chat-model",
                 "model_sha": "sha-chat"}
    d._serving["running"] = True
    omd.bind_duty(d)
    return d, req


def _read(t, avail):
    return omd.read_once(t, lambda: (avail, None, False), None)


def test_the_embeddings_are_enough_and_the_chat_stays_alive_through_a_minute(tmp_path):
    now = [0.0]
    d, req = _duty(tmp_path, now)
    omd.bind(_FakeEnc())
    for t in (0.0, 5.0, 10.0):                       # the act: 700 MiB of a 1,024 reserve, three reads running
        assert _read(t, 700.0) in ("act", None)
    assert omd.acting() is True
    assert worker._gate_reason(None) is None, "level 1 gives no gate word"
    res = None
    for k in range(12):                              # the embeddings gave back: 1,000 MiB, a minute of reads
        t = 15.0 + 5.0 * k
        now[0] = t
        _read(t, 1000.0)
        res = d.tick()
        assert not str(res).startswith("stopped:"), res
    assert d._active is not None, "the chat plan went when it should have stayed"


def test_an_act_that_does_not_give_enough_back_stops_the_chat_with_owner_memory_once(tmp_path):
    now = [0.0]
    d, req = _duty(tmp_path, now)
    omd.bind(_FakeEnc())
    for t in (0.0, 5.0, 10.0):
        _read(t, 700.0)
    stopped = None
    for k in range(4):                               # three more under three quarters: level 2
        t = 15.0 + 5.0 * k
        now[0] = t
        _read(t, 700.0)
        r = d.tick()
        if r == "stopped:owner_memory":
            stopped = (k, r)
            break
    assert stopped is not None, "the duty did not stop the chat with owner_memory"
    assert d._active is None
    assert req.exists() and "owner_memory" in req.read_text(encoding="utf-8")
    first = req.read_text(encoding="utf-8")
    # auditor-3 (18:32:04Z): it stops once; four rounds more give no second stop and no rewritten request
    count = 0
    for k in range(4, 8):
        t = 15.0 + 5.0 * k
        now[0] = t
        _read(t, 700.0)
        if d.tick() == "stopped:owner_memory":
            count += 1
    assert count == 0, "the duty stopped the chat a second time"
    assert req.read_text(encoding="utf-8") == first, "the request was rewritten after the stop"
