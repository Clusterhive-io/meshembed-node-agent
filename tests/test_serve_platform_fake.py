"""S-1 part 2 (auditor-3 10:28:54Z): a made-up platform that is NOT Linux, handed to ServeDuty. The duty asks only the platform for
start, health, running, the answer's connection and stop; no request file is written; the duty's own logic does the rest.

Run after the window's END, with the other serve tests (not on 189 before then)."""
from __future__ import annotations

from typing import Any, List, Optional, Tuple

import pytest

from meshembed_node import serve_duty as SDY

from test_serve_duty import PINS
from test_serve_mvp import NOW, _key, _plan  # noqa: F401  (the signed-plan helpers of the serve tests)

pytestmark = pytest.mark.unit


class FakeNotLinux:
    """A made-up serving part of a system that is not Linux: no unit, no request file, no Unix socket."""

    def __init__(self) -> None:
        self.calls: List[Tuple[Any, ...]] = []
        self.health_answer = True
        self._running: Optional[str] = None

    def present(self) -> bool:
        return True

    def start(self, envelope: Any) -> None:
        self.calls.append(("start", envelope["plan"]["plan_id"]))
        self._running = envelope["plan"]["plan_id"]

    def renew(self, envelope: Any) -> bool:
        self.calls.append(("renew", envelope["plan"]["plan_id"]))
        return False                       # this system cannot renew in place: the duty must start at once

    def stop(self, reason: str) -> None:
        self.calls.append(("stop", reason))
        self._running = None

    def running(self) -> Optional[str]:
        return self._running

    def last_result(self) -> Any:
        return None

    def health(self) -> bool:
        self.calls.append(("health",))
        return self.health_answer

    def connect(self, timeout: float) -> Any:
        self.calls.append(("connect", timeout))
        raise AssertionError("a test serve_once does not open a connection")


def _drain(spawned: List[Any]) -> None:
    """The duty's spawn queues the staging work (as in test_serve_duty.World); the test runs it, one round at a time."""
    while spawned:
        spawned.pop(0)()


def _duty(tmp_path, fake: FakeNotLinux):
    _, trust = _key()
    asked: List[Any] = []
    spawned: List[Any] = []

    def serve_once(post, node_id, models, *, decide, sock, stop_path, serving, opener=None, **_kw):
        ok, why = decide()
        if not ok:
            return f"yield:{why}"
        asked.append((models, opener == fake.connect))   # bound methods: compare with ==, the platform's connection
        return "served"

    d = SDY.ServeDuty("node-a", lambda *a: (204, None), gate=lambda: None, paused=lambda: False,
                      stage=lambda sha: True, model_id_for=lambda sha: "meshembed/qwen3-4b-q8",
                      request=tmp_path / "serve-request", clock=lambda: NOW, trusted=trust,
                      serve_once=serve_once, spawn=spawned.append, platform=fake)
    d.spawned = spawned                          # the tests drain it between the two intake rounds
    return d, asked


def test_a_non_linux_platform_starts_answers_and_stops_and_touches_no_file(tmp_path):
    fake = FakeNotLinux()
    d, asked = _duty(tmp_path, fake)
    env = _plan(draft_sha=None)
    d.on_get_job({"pinned_models": PINS, "serve_plans": [env]})     # queues the staging
    _drain(d.spawned)
    d.on_get_job({"pinned_models": PINS, "serve_plans": [env]})     # starts it
    assert [c for c in fake.calls if c[0] == "start"] == [("start", "sv-1")], "one start, asked of the platform"
    assert d.health() is True and ("health",) in fake.calls, "health comes from the platform, not from the test world"
    assert d.running_plan() == "sv-1", "running comes from the platform"
    d.tick()
    assert asked and asked[-1][1] is True, "an answer is asked through the platform's connection"
    d._stop("plan_expired")
    assert ("stop", "plan_expired") in fake.calls, "stop goes to the platform with its reason"
    assert not (tmp_path / "serve-request").exists(), "no request file: this system has none"


def test_a_refused_renew_starts_the_renewed_plan_at_once(tmp_path):
    """The renewal is asked of the platform; it refuses (returns False); the duty starts the renewed plan now, not after
    RENEW_WAIT_S. Expected calls: start of the first plan, renew of the second, start of the second. No file."""
    fake = FakeNotLinux()
    d, _ = _duty(tmp_path, fake)
    env1 = _plan(draft_sha=None)
    env2 = _plan(plan_id="sv-2", nonce="n-2", draft_sha=None)
    d.on_get_job({"pinned_models": PINS, "serve_plans": [env1]})    # queues the staging
    _drain(d.spawned)
    d.on_get_job({"pinned_models": PINS, "serve_plans": [env1]})    # starts sv-1
    d.on_get_job({"pinned_models": PINS, "serve_plans": [env2]})    # the renewal, refused in place: start of sv-2 now
    asks = [c for c in fake.calls if c[0] in ("start", "renew")]
    assert asks == [("start", "sv-1"), ("renew", "sv-2"), ("start", "sv-2")], asks
    assert not (tmp_path / "serve-request").exists()


def test_a_yield_stops_through_the_platform_once_and_writes_no_file(tmp_path):
    """The real serve_once reaches its own yield. One active tick calls the gate twice: once in tick's own check, once in
    serve_once's decide. The gate answers free, free (tick 1: the server is asked once), then free at tick's check and
    owner_memory at serve_once's decide (tick 2: the yield). Expected: exactly one stop, at the platform, with its reason; no
    request file; nothing fetched after the yield; the plan not started again. Red without `stopper` in _opener()."""
    from meshembed_node import serve_client as SC

    fake = FakeNotLinux()
    _, trust = _key()
    seq: List[Optional[str]] = []
    posts: List[str] = []

    def gate():
        return seq.pop(0) if seq else "owner_memory"

    def post(path, body, timeout):
        posts.append(path)
        return (204, None)

    spawned: List[Any] = []
    d = SDY.ServeDuty("node-a", post, gate=gate, paused=lambda: False,
                      stage=lambda sha: True, model_id_for=lambda sha: "meshembed/qwen3-4b-q8",
                      request=tmp_path / "serve-request", clock=lambda: NOW, trusted=trust,
                      serve_once=SC.serve_once, spawn=spawned.append, platform=fake)
    seq[:] = [None, None, None, None]           # the two intake rounds: the gate free, so the plan is not refused at intake
    d.on_get_job({"pinned_models": PINS, "serve_plans": [_plan(draft_sha=None)]})
    _drain(spawned)
    d.on_get_job({"pinned_models": PINS, "serve_plans": [_plan(draft_sha=None)]})
    seq[:] = []                                 # the intake's leftovers cleared
    seq[:] = [None, None]                       # tick 1: tick's check free, serve_once's decide free
    d.tick()
    assert posts == ["/nodes/serve/next"], posts
    seq[:] = [None, "owner_memory"]             # tick 2: tick's check free, serve_once's decide blocked: the yield
    d.tick()
    d.tick()                                    # tick 3: nothing active, nothing running: no stop, no fetch
    stops = [c for c in fake.calls if c[0] == "stop"]
    assert stops == [("stop", "owner_memory")], stops
    assert [c for c in fake.calls if c[0] == "start"] == [("start", "sv-1")], "the plan is not started again"
    assert posts == ["/nodes/serve/next"], "nothing more is fetched after the yield"
    assert not (tmp_path / "serve-request").exists()
