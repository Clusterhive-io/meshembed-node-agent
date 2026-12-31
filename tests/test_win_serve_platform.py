"""The Windows serve adapter (win_serve_platform.py) over a fake launcher and a fake verify, with real envelope shapes
{"plan": body, "sig", "kid"}. Pure: any machine."""
import re
import time
from pathlib import Path

import pytest

from meshembed_node import win_serve_platform as P
from meshembed_node.win_launch_words import REFUSAL_WORDS, WORKER_WORDS

pytestmark = pytest.mark.unit


def env(sig="ok", pid="A"):
    body = {"plan_id": pid, "node_id": "n1", "model_sha": "m", "draft_sha": None, "ctx": 4096, "slots": 2}
    return {"plan": body, "sig": sig, "kid": "k1"}


class FakeL:
    def __init__(self):
        self.state, self.starts, self.renews, self.stops = None, [], [], []
        self.renew_answer, self.run_pass_raises, self.passes = True, False, 0
        self.last = None
        self.kept_flag = False

    def kept(self):
        return self.kept_flag

    def start(self, plan, verified):
        self.starts.append(plan["plan_id"])
        self.state = plan["plan_id"]

    def renew(self, plan, verified):
        self.renews.append(plan["plan_id"])
        return self.renew_answer

    def stop(self, reason):
        self.stops.append(reason)
        if not getattr(self, "stop_refuses", False):
            self.state = None

    def running(self):
        return self.state

    def has_server(self):
        return self.state is not None

    def shown(self):
        return {"running": self.state, "last": self.last}

    def run_pass(self):
        self.passes += 1
        if self.run_pass_raises:
            raise RuntimeError("the pass")


def _verify(e, nonces, now):
    if e["sig"] == "bad":
        raise Exception("serve_plan_bounds")
    if e["sig"] == "replay":
        raise Exception("plan_replayed")
    if e["sig"] == "odd":
        raise Exception("the text of some error")
    return dict(e["plan"])


def _adapter(l=None, **kw):
    return P.WinServePlatform(l or FakeL(), "n1", verify=_verify, **kw)


def test_present_is_false_until_it_is_wired():
    assert _adapter().present() is False


def test_start_takes_the_number_then_starts_and_the_refusal_carries_the_real_plan_id():
    l = FakeL()
    a = _adapter(l)
    a.start(env(pid="A"))
    assert l.starts == ["A"]
    a.start(env("bad", pid="B"))
    assert a.last_result() == {"result": "refused:serve_plan_bounds", "at": a.last_result()["at"], "plan_id": "B"}


def test_a_refused_envelope_takes_no_number_and_starts_nothing():
    l = FakeL()
    a = _adapter(l)
    a.start(env("replay", pid="A"))
    assert l.starts == []
    assert a.last_result()["result"] == "refused:plan_replayed"


def test_an_odd_text_is_plan_refused_and_a_plan_id_outside_the_verifier_form_is_none():
    a = _adapter()
    a.start(env("odd", pid="A"))
    assert a.last_result()["result"] == "refused:plan_refused" and a.last_result()["plan_id"] == "A"
    b = _adapter()
    b.start({"plan": {"plan_id": "bad id!"}, "sig": "odd", "kid": "k"})
    assert b.last_result()["plan_id"] is None


def test_a_renewal_the_worker_accepts_is_taken_and_one_it_refuses_is_not():
    l = FakeL()
    a = _adapter(l)
    a.start(env(pid="A"))
    assert a.renew(env(pid="A2")) is True and l.renews == ["A2"]
    l.renew_answer = False
    assert a.renew(env(pid="A3")) is False


def test_a_renewal_whose_envelope_does_not_verify_is_refused_and_not_asked():
    l = FakeL()
    a = _adapter(l)
    a.start(env(pid="A"))
    assert a.renew(env("bad", pid="A2")) is False and l.renews == []
    assert a.last_result()["result"] == "refused:renewal_not_verified"


def test_stop_reason_outside_the_list_is_sent_as_other():
    l = FakeL()
    a = _adapter(l)
    a.stop("something else")
    a.stop("plan_revoked")
    assert l.stops == ["other", "plan_revoked"]


def test_connect_follows_the_workers_mark_for_the_running_server():
    l = FakeL()
    a = _adapter(l, connector=lambda t: ("conn", t))
    with pytest.raises(RuntimeError):
        a.connect(1.0)
    a.start(env(pid="A"))
    l.kept_flag = True                        # the worker let the output go for this server
    assert a.connect(1.0) == ("conn", 1.0)


def test_health_without_a_probe_is_false_and_a_probe_is_called_with_two_seconds_at_most():
    assert _adapter().health() is False
    seen = []
    l = FakeL()
    l.kept_flag = True                              # the worker's mark is set: only then is the probe asked
    assert _adapter(l, health_probe=lambda t: seen.append(t) or True).health() is True
    assert seen == [P.HEALTH_WAIT_S] and P.HEALTH_WAIT_S <= 2.0


def test_halt_ends_the_server_and_the_loop_drains_it():
    l = FakeL()
    a = _adapter(l)
    a.start(env(pid="A"))
    a.start_thread()
    time.sleep(0.1)
    a.halt()
    a._thread.join(timeout=2)
    assert not a._thread.is_alive() and l.stops[-1] == "shutdown" and l.running() is None


def test_a_dead_loop_ends_the_server_with_a_word_and_empties_running():
    l = FakeL()
    a = _adapter(l)
    a.start(env(pid="A"))
    l.run_pass_raises = True
    a.start_thread()
    a._thread.join(timeout=2)
    assert a.failure() == "serve_thread_failed" and "serve_thread_failed" in WORKER_WORDS
    assert l.running() is None and l.stops[-1] == "worker_failed"
    assert a.last_result()["result"] == "stopped:worker_failed"


def test_every_word_the_envelope_check_can_send_stands_in_the_refusal_list():
    src = (Path(P.__file__).parent / "serve_plan.py").read_text(encoding="utf-8")
    words = set(re.findall(r'PlanRejected\("([a-z_]+)"\)', src))
    assert words and words <= REFUSAL_WORDS, sorted(words - REFUSAL_WORDS)


# ---- point 6 (number as a whole) and point 4 (the latest word counts)
def test_number_writer_refuses_a_seen_nonce_with_the_real_store_across_a_new_worker(tmp_path):
    from meshembed_node.split_plan_verify import NonceStore
    store_path = tmp_path / "nonces.json"
    take = P.number_writer(NonceStore(store_path), clock=lambda: 1000.0)
    plan = {"plan_id": "A", "nonce": "n-1", "expires_at": 4_000_000_000}
    take(plan, "start")
    with pytest.raises(RuntimeError):
        P.number_writer(NonceStore(store_path), clock=lambda: 1000.0)(plan, "start")   # a new worker, the same store file


def test_last_result_is_the_later_of_our_refusal_and_the_workers_word():
    l = FakeL()
    a = _adapter(l)
    a.start(env("bad", pid="A"))
    assert a.last_result()["result"] == "refused:serve_plan_bounds"
    l.last = {"result": "stopped:server_ended", "at": 1, "plan_id": "A"}      # the worker shows something newer
    assert a.last_result()["result"] == "stopped:server_ended"


# ---- point 7 (joint test, auditor MAIN 16:25:58Z, 7; auditor-3 16:26:42Z, 7): adapter, number writer on the real store,
# worker and clear_gated together; only the Windows edge (the process, the clearing's file system answers) is faked
def _joint_adapter(tmp_path, clear_one, is_link, clock):
    from meshembed_node import win_launch_rights as R
    from meshembed_node import win_launch_worker as W
    from meshembed_node.split_plan_verify import NonceStore
    from test_win_launch_worker import Fake

    f = Fake()
    f.now = clock()
    base = "C:\\\\b"
    store = NonceStore(tmp_path / "nonces.json")

    def clear(budget):
        return R.clear_gated(True, base, base + "\\\\run", base + "\\\\model", base + "\\\\sock",
                             None, "C:\\\\p", "M", False, is_link, lambda p, keep=(), until=None, clock=None: clear_one(p), until=None, clock=None)

    launcher = W.Launcher(f.start_server, f.end_server, f.server_gone, clear, f.clock, f.mono_clock,
                          lambda new, cur: True, f.look, take_number=P.number_writer(store, clock=lambda: f.now))

    def verify(e, nonces, now):
        body = dict(e["plan"])
        body["nonce"] = e.get("nonce", "n-" + body["plan_id"])
        return body

    a = P.WinServePlatform(launcher, "n1", verify=verify)
    return f, launcher, a


def _env_at(f, pid, nonce=None):
    body = {"plan_id": pid, "node_id": "n1", "model_sha": "m", "draft_sha": None, "ctx": 4096, "slots": 2,
            "expires_at": int(f.now) + 600}
    e = {"plan": body, "sig": "ok", "kid": "k1"}
    if nonce is not None:
        e["nonce"] = nonce
    return e


def test_joint_a_file_that_never_goes_starts_the_chat_and_the_second_envelope_with_the_same_nonce_is_replayed(tmp_path):
    f, L, a = _joint_adapter(tmp_path, clear_one=lambda p, keep=(), until=None, clock=None: (0, 1), is_link=lambda p: False,
                             clock=lambda: 1_000_000.0)
    a.start(_env_at(f, "A", nonce="n-A"))
    for _ in range(60):
        L.run_pass()
        f.now += 0.5
        f.mono += 0.5
    assert L.running() == "A" and L.shown()["rights"] == "rights_not_removed"
    a.stop("paused")
    for _ in range(60):
        L.run_pass()
        f.now += 0.5
        f.mono += 0.5
    a.start(_env_at(f, "A2", nonce="n-A"))                 # the same nonce again, through a new worker on the same store
    for _ in range(4):
        L.run_pass()
        f.now += 0.5
        f.mono += 0.5
    assert L.running() is None and a.last_result()["result"] == "refused:plan_replayed"


def test_joint_a_junction_in_place_of_the_socket_folder_means_no_start(tmp_path):
    f, L, a = _joint_adapter(tmp_path, clear_one=lambda p, keep=(), until=None, clock=None: (0, 0),
                             is_link=lambda p: p == "C:\\\\b\\\\sock", clock=lambda: 1_000_000.0)
    a.start(_env_at(f, "A", nonce="n-A"))
    for _ in range(60):
        L.run_pass()
        f.now += 0.5
        f.mono += 0.5
    assert f.started == [] and L.running() is None


def test_health_is_no_until_the_workers_mark_is_set_even_when_the_probe_says_yes():
    l = FakeL()
    l.kept_flag = False
    a = _adapt_probe(l, lambda t: True)
    assert a.health() is False, "no question is fetched before the output is let go"
    l.kept_flag = True
    assert a.health() is True


def _adapt_probe(l, probe):
    return P.WinServePlatform(l, "n1", verify=_verify, health_probe=probe)


def test_the_drain_word_is_read_by_last_result_when_a_server_never_goes(monkeypatch):
    monkeypatch.setattr(P.time, "sleep", lambda s: None)      # the drain's pauses are not waited for in the test
    l = FakeL()
    a = _adapter(l)
    a.start(env(pid="A"))
    l.last = {"result": "started:A", "at": 1, "plan_id": "A"}   # the worker has a word of its own before the drain
    l.stop_refuses = True                          # the server never goes: the state stays, has_server stays true
    a._drain()
    assert a.last_result()["result"] == "stopped:worker_failed", "the drain's word is what the duty reads"
