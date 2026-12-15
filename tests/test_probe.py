"""M2 build #4, node half: measure only the members of a VERIFIED probe plan, numbers only."""
from __future__ import annotations

import base64
import json
import socket
import time
from pathlib import Path

import pytest

from meshembed_node import probe as P
from meshembed_node import split_plan_verify as V

pytestmark = pytest.mark.unit

GOLD = json.loads((Path(__file__).parent / "fixtures" / "split_plan_golden.json").read_text())
TRUST = {"v1": GOLD["public_key_b64"]}
WG = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="


_ORIG_RUN_ONCE = P.run_once      # the un-wrapped function, for the tests that pin the no-dated-fetch contract


def _good_dated_for(post):
    """A dated plan fetch whose Date is the local time (the skew is zero): the harness for tests that do not study the clock."""
    def fn(path, payload):
        return post(path, payload), _date_at(int(time.time())), time.time()
    return fn


@pytest.fixture(autouse=True)
def _dated_fetch_by_default(monkeypatch):
    # P-3 fail closed: a run without a dated plan fetch measures nothing. The existing tests get a good dated fetch by default,
    # so they keep testing what they test. The contract is pinned separately (test_p3_no_dated_fetch_means_no_measure).
    def wrapped(post, my_node_id, *a, post_dated=None, **kw):
        return _ORIG_RUN_ONCE(post, my_node_id, *a, post_dated=post_dated or _good_dated_for(post), **kw)
    monkeypatch.setattr(P, "run_once", wrapped)


@pytest.fixture(autouse=True)
def _no_real_sleep(monkeypatch):
    # P4 node half: the shared window waits until its start; the tests must not wait in real time
    monkeypatch.setattr(P.time, "sleep", lambda s: None)
    monkeypatch.setattr(P, "_daemon_keep", lambda pid, now: True)     # never write the real split-keep from a test


def _probe_env(members, *, kind="probe", lifetime=3600, nonce="ab" * 16):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    k = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(GOLD["seed_hex"]))
    probe = kind == "probe"
    body = {"v": 3, "type": "meshembed.split_plan", "kind": kind, "plan_id": "sp-probe0000000000000000000",
            "job_id": None if probe else "job-1", "model_sha": None if probe else "0" * 64,
            "coordinator": None if probe else members[0][0],
            "members": [{"node_id": n, "overlay_ip": ip, "wg_pubkey": WG,
                         "layers": None if probe else [i, i + 1], "endpoint": None} for i, (n, ip) in enumerate(members)],
            "expires_at": int(time.time()) + lifetime, "nonce": nonce,
            "n_layer": None if probe else len(members) - 1, "ngl": None if probe else len(members) - 1,
            "ts": None if probe else [1] * (len(members) - 1)}
    return {"plan": body, "sig": base64.b64encode(k.sign(V.canonical(body))).decode(), "kid": "v1"}


class FakeBackend:
    def __init__(self, env):
        self.env, self.reports = env, []

    def __call__(self, path, payload):
        if path == "/node_probe_plan":
            assert payload == {"node_id": "me"}
            return {"plan": self.env}
        assert path == "/node_probe_report"
        self.reports.append(payload)
        return {"ok": True, "stored": len(payload["results"])}


MEMBERS = [("me", "10.44.0.1"), ("peer-a", "10.44.0.2"), ("peer-b", "10.44.0.3")]


def test_measures_only_the_other_members_and_reports_numbers_only(tmp_path):
    be, asked = FakeBackend(_probe_env(MEMBERS)), []
    n = P.run_once(be, "me", nonces=V.NonceStore(tmp_path / "n.json"), trusted=TRUST,
                   measure_fn=lambda ip: asked.append(ip) or 1.5)
    assert n == 2 and asked == ["10.44.0.2", "10.44.0.3"]                 # never itself, nothing else
    assert be.reports == [{"node_id": "me", "plan_id": "sp-probe0000000000000000000",
                           "results": [{"peer_node_id": "peer-a", "rtt_ms": 1.5},
                                       {"peer_node_id": "peer-b", "rtt_ms": 1.5}]}]


def test_an_unverified_plan_measures_nothing(tmp_path):
    """No compiled-in key (today's daemons): every plan refused, no packet sent, no report."""
    be, asked = FakeBackend(_probe_env(MEMBERS)), []
    assert P.run_once(be, "me", nonces=V.NonceStore(tmp_path / "n.json"),
                      measure_fn=lambda ip: asked.append(ip) or 1.0) is None
    assert asked == [] and be.reports == []


def test_a_tampered_target_is_refused_before_any_measurement(tmp_path):
    env = _probe_env(MEMBERS)
    env["plan"]["members"][1]["overlay_ip"] = "10.44.9.9"            # redirect a probe -> sig fails
    be, asked = FakeBackend(env), []
    assert P.run_once(be, "me", nonces=V.NonceStore(tmp_path / "n.json"), trusted=TRUST,
                      measure_fn=lambda ip: asked.append(ip) or 1.0) is None
    assert asked == [] and be.reports == []


def test_a_split_plan_is_not_a_probe_plan(tmp_path):
    be, asked = FakeBackend(_probe_env(MEMBERS, kind="primary")), []
    assert P.run_once(be, "me", nonces=V.NonceStore(tmp_path / "n.json"), trusted=TRUST,
                      measure_fn=lambda ip: asked.append(ip) or 1.0) is None
    assert asked == []


def test_a_plan_not_naming_this_node_measures_nothing(tmp_path):
    be, asked = FakeBackend(_probe_env([("x", "10.44.0.5"), ("y", "10.44.0.6")])), []
    assert P.run_once(be, "me", nonces=V.NonceStore(tmp_path / "n.json"), trusted=TRUST,
                      measure_fn=lambda ip: asked.append(ip) or 1.0) is None
    assert asked == []


def test_unreachable_peers_are_left_out_and_nothing_measured_sends_no_report(tmp_path):
    be = FakeBackend(_probe_env(MEMBERS))
    assert P.run_once(be, "me", nonces=V.NonceStore(tmp_path / "n.json"), trusted=TRUST,
                      measure_fn=lambda ip: None) == 0
    assert be.reports == []
    be2 = FakeBackend(_probe_env(MEMBERS, nonce="cd" * 16))
    P.run_once(be2, "me", nonces=V.NonceStore(tmp_path / "n.json"), trusted=TRUST,
               measure_fn=lambda ip: 2.0 if ip.endswith(".3") else None)
    assert be2.reports[0]["results"] == [{"peer_node_id": "peer-b", "rtt_ms": 2.0}]


def test_no_plan_pending_is_a_no_op(tmp_path):
    assert P.run_once(lambda path, payload: {"plan": None}, "me", trusted=TRUST,
                      nonces=V.NonceStore(tmp_path / "n.json")) is None


def test_off_unless_enabled(monkeypatch):
    monkeypatch.delenv("MESHEMBED_ENABLE_SPLIT", raising=False)
    assert P.enabled() is False
    monkeypatch.setenv("MESHEMBED_ENABLE_SPLIT", "1")
    assert P.enabled() is True


def test_tcp_fallback_measures_a_round_trip_when_icmp_is_refused():
    """Closed port -> RST -> one RTT; open port -> SYN/ACK -> one RTT. No exec, no listener of ours."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)
    try:
        port = srv.getsockname()[1]
        assert len(P._tcp_rtts("127.0.0.1", 3, 1.0, port=port)) == 3
    finally:
        srv.close()
    assert len(P._tcp_rtts("127.0.0.1", 2, 1.0, port=port)) == 2          # now closed: RST
    assert P.measure("127.0.0.1", pings=2, timeout=1.0, icmp_socket=lambda: None) is not None


def test_no_answer_is_no_number():
    # TEST-NET-1 is never routed: timeout / unreachable -> None, never a made-up value
    assert P.measure("192.0.2.1", pings=1, timeout=0.3, icmp_socket=lambda: None) is None


def test_icmp_is_used_when_the_kernel_allows_it():
    sock = P._icmp_socket()
    if sock is None:
        pytest.skip("net.ipv4.ping_group_range excludes this gid (the TCP fallback covers it)")
    sock.close()
    assert P.measure("127.0.0.1", pings=2, timeout=1.0) is not None


# ---- PROBE-NONCE (0.3.86): the daemon's look does not consume the nonce; a late launcher still gets measured ----

def test_a_late_launcher_still_gets_the_plan_measured_on_the_next_delivery(tmp_path, monkeypatch):
    """The 11-19 failure: first look at the plan, the launcher not up within the daemon's wait (overlay_up False) -> nothing measured;
    the backend re-delivers the SAME plan at the next poll -> it used to be refused plan_replayed (nonce consumed at the first look)."""
    monkeypatch.setenv("HOME", str(tmp_path))                              # the default nonce file would be HOME/.meshembed/...
    be = FakeBackend(_probe_env(MEMBERS))
    m = lambda ip: 1.5                                                    # noqa: E731
    assert P.run_once(be, "me", trusted=TRUST, measure_fn=m, overlay_up=lambda env: False) is None
    assert be.reports == []
    n = P.run_once(be, "me", trusted=TRUST, measure_fn=m, overlay_up=lambda env: True)      # the same plan, delivered again
    assert n == 2 and len(be.reports) == 1
    assert {r["peer_node_id"] for r in be.reports[0]["results"]} == {"peer-a", "peer-b"}
    assert not (tmp_path / ".meshembed" / "split-plan-nonces.json").exists()   # nothing was remembered by the daemon


def test_the_signature_node_kind_and_expiry_are_still_checked_without_a_nonce_store(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    m = lambda ip: 1.5                                                    # noqa: E731
    bad = _probe_env(MEMBERS)
    bad["sig"] = base64.b64encode(b"x" * 64).decode()
    assert P.run_once(FakeBackend(bad), "me", trusted=TRUST, measure_fn=m) is None          # forged
    assert P.run_once(FakeBackend(_probe_env(MEMBERS, lifetime=-5)), "me", trusted=TRUST, measure_fn=m) is None   # expired
    assert P.run_once(FakeBackend(_probe_env(MEMBERS, kind="primary")), "me", trusted=TRUST, measure_fn=m) is None  # not a probe
    other = _probe_env([("someone-else", "10.44.0.9"), ("peer-a", "10.44.0.2")])
    assert P.run_once(FakeBackend(other), "me", trusted=TRUST, measure_fn=m) is None        # does not name this node


def test_an_explicit_nonce_store_still_refuses_a_replay(tmp_path):
    """The nonce parameter is unchanged for a caller that passes a real store (the launcher-side rule, and the old behaviour)."""
    be = FakeBackend(_probe_env(MEMBERS))
    ns = V.NonceStore(tmp_path / "n.json")
    m = lambda ip: 1.5                                                    # noqa: E731
    assert P.run_once(be, "me", nonces=ns, trusted=TRUST, measure_fn=m) == 2
    assert P.run_once(be, "me", nonces=ns, trusted=TRUST, measure_fn=m) is None


# ---- T89-3 (N15 option (i)): a peer that did not answer the first pass is measured again, inside the lease ----

import struct                                                           # noqa: E402
import types                                                            # noqa: E402

PID = "sp-probe0000000000000000000"


class _Clock:
    def __init__(self):
        self.t = 5000.0

    def __call__(self):
        return self.t


class _Stop:
    """threading.Event stand-in: wait() advances the fake clock by the timeout and records it."""

    def __init__(self, clk):
        self.clk, self.waits, self.flag = clk, [], False

    def wait(self, timeout=None):
        self.waits.append(timeout)
        if self.flag:
            return True
        self.clk.t += timeout
        return False

    def is_set(self):
        return self.flag


def _run(be, *, answers, clk, stop, cost=0.0, alive=lambda pid: True, lifetime=3600, tmp_path, on_call=None, **kw):
    """run_once with fake clock/stop/measure. answers(ip, t_rel) -> rtt or None; cost advances the clock per measure call."""
    t0, calls = clk.t, []
    exp = be.env["plan"]["expires_at"]

    def fake_measure(ip, alive=None):
        calls.append((clk.t - t0, ip, alive))
        if on_call:
            on_call(len(calls), alive)
        rtt = answers(ip, clk.t - t0)
        clk.t += cost
        return rtt

    n = P.run_once(be, "me", nonces=V.NonceStore(tmp_path / "n.json"), trusted=TRUST, measure_fn=fake_measure,
                   overlay_alive=alive, stop=stop, clock=clk, wall=lambda: exp - lifetime, **kw)
    return n, calls


def test_t1_a_peer_that_comes_up_60_s_later_is_measured(tmp_path):
    be, clk = FakeBackend(_probe_env(MEMBERS)), _Clock()
    n, calls = _run(be, answers=lambda ip, t: 1.5 if ip == "10.44.0.2" else (2.5 if t >= 60 else None),
                    clk=clk, stop=_Stop(clk), tmp_path=tmp_path)
    assert [r["results"] for r in be.reports] == [[{"peer_node_id": "peer-a", "rtt_ms": 1.5}],
                                                   [{"peer_node_id": "peer-b", "rtt_ms": 2.5}]]      # report 1, then ONE more
    assert [c[1] for c in calls].count("10.44.0.2") == 1                                          # a peer with a number is never re-measured
    assert n == 2


ONE_PEER = [("me", "10.44.0.1"), ("peer-a", "10.44.0.2")]


def test_t2a_no_measure_starts_after_the_window(tmp_path):
    be, clk = FakeBackend(_probe_env(ONE_PEER)), _Clock()
    n, calls = _run(be, answers=lambda ip, t: None, clk=clk, stop=_Stop(clk), cost=10.0, tmp_path=tmp_path)
    starts = [c[0] for c in calls if c[1] == "10.44.0.2"]
    assert starts and max(starts) <= 160.0 and len(starts) == 9      # WINDOW_S - MEASURE_BOUND_S, and the plan's "9 calls" arithmetic
    assert n == 0 and be.reports == []


def test_t2d_a_start_needs_one_measure_bound_of_time_left_even_when_measures_are_instant(tmp_path):
    be, clk = FakeBackend(_probe_env(ONE_PEER)), _Clock()
    _n, calls = _run(be, answers=lambda ip, t: None, clk=clk, stop=_Stop(clk), cost=0.0, tmp_path=tmp_path)
    starts = [c[0] for c in calls]
    assert max(starts) == 160.0 and len(starts) == 17                  # 0,10,..,160; a start at 170 would leave no room for one measure


def test_t2b_no_measure_starts_after_the_plans_signed_end(tmp_path):
    # P-5 (contract change on purpose): the old pin was 'no measure after the signed end, from my own overlay-up time'.
    # Now the round's shared window is [anchor + LEAD, anchor + LEAD + WINDOW_S] with anchor = expires - PROBE_LIFETIME_S.
    # A probe plan whose expiry is only 60 s away has its window in the past: nothing is measured at all.
    be, clk = FakeBackend(_probe_env(MEMBERS, lifetime=60)), _Clock()
    _n, calls = _run(be, answers=lambda ip, t: None, clk=clk, stop=_Stop(clk), cost=10.0, lifetime=60, tmp_path=tmp_path)
    assert calls == []


def test_p1_the_start_lead_is_the_poll_interval_plus_30_seconds():
    # P-1: a member fetches anywhere in [anchor, anchor + INTERVAL_S]; the start must come after the last fetch.
    assert P.PROBE_START_LEAD_S == P.INTERVAL_S + 30
    assert P.PROBE_START_LEAD_S + P.WINDOW_S < P.PROBE_LIFETIME_S          # the window ends well inside the signed lifetime


def test_t2c_every_start_is_decided_from_the_clock_not_an_assumed_10_s(tmp_path):
    be, clk = FakeBackend(_probe_env(ONE_PEER)), _Clock()
    _n, calls = _run(be, answers=lambda ip, t: None, clk=clk, stop=_Stop(clk), cost=15.0, tmp_path=tmp_path)
    starts = [c[0] for c in calls if c[1] == "10.44.0.2"]
    assert max(starts) <= 160.0 and len(starts) == 7                  # starts 0,25,50,75,100,125,150; 175 + 10 > 170


def test_t3_no_target_outside_the_plan_and_an_answered_peer_is_never_repeated(tmp_path):
    be, clk = FakeBackend(_probe_env(MEMBERS + [("peer-c", "10.44.0.4")])), _Clock()
    _n, calls = _run(be, answers=lambda ip, t: 1.0 if ip == "10.44.0.2" else None, clk=clk, stop=_Stop(clk), tmp_path=tmp_path)
    ips = [c[1] for c in calls]
    assert set(ips) <= {"10.44.0.2", "10.44.0.3", "10.44.0.4"} and "10.44.0.1" not in ips
    assert ips.count("10.44.0.2") == 1 and ips.count("10.44.0.3") > 1 and ips.count("10.44.0.4") > 1


def test_t4_the_lease_is_renewed_only_for_this_plan_and_never_past_its_signed_expiry(tmp_path, monkeypatch):
    # P-2 (auditor 05:03:11Z): the probe renews the lease with the daemon's touch_keep at start and at start+90 s.
    # This CHANGES the old pin ('the probe never touches the lease'): recorded here, with the new contract.
    calls = []
    monkeypatch.setattr(P, "_daemon_keep", lambda pid, now: calls.append((pid, now)) or True)
    be, clk = FakeBackend(_probe_env(MEMBERS)), _Clock()
    expires = be.env["plan"]["expires_at"]
    _run(be, answers=lambda ip, t: None, clk=clk, stop=_Stop(clk), cost=10.0, tmp_path=tmp_path)
    assert calls and all(pid == PID for pid, _ in calls)          # only this plan's entry
    assert all(now <= expires for _, now in calls)                # never stretched past the signed expiry


def test_t5_stop_ends_the_retries(tmp_path):
    be, clk = FakeBackend(_probe_env(MEMBERS)), _Clock()
    stop = _Stop(clk)
    _n, calls = _run(be, answers=lambda ip, t: None, clk=clk, stop=stop, tmp_path=tmp_path,
                     on_call=lambda k, alive: setattr(stop, "flag", True) if k == 3 else None)       # set during the first retry round
    assert len(calls) == 3                                             # first pass (2 peers) + one retry measure, then nothing
    be2, clk2 = FakeBackend(_probe_env(MEMBERS, nonce="cd" * 16)), _Clock()
    stop2 = _Stop(clk2)
    stop2.flag = True                                                  # already set: nothing is measured (auditor 05:16:28Z (2): the drain check is unconditional)
    _n2, calls2 = _run(be2, answers=lambda ip, t: None, clk=clk2, stop=stop2, tmp_path=tmp_path)
    assert len(calls2) == 0                                            # CHANGED PIN: was 2 (the first pass ran before the drain was checked)


def test_t6_all_answer_at_once_means_no_retry_and_one_report_as_today(tmp_path):
    be, clk, stop = FakeBackend(_probe_env(MEMBERS)), _Clock(), None
    stop = _Stop(clk)
    n, calls = _run(be, answers=lambda ip, t: 1.5, clk=clk, stop=stop, tmp_path=tmp_path)
    assert n == 2 and stop.waits == [] and len(calls) == 2
    assert be.reports == [{"node_id": "me", "plan_id": PID, "results": [{"peer_node_id": "peer-a", "rtt_ms": 1.5},
                                                                        {"peer_node_id": "peer-b", "rtt_ms": 1.5}]}]


def test_t6b_without_overlay_alive_there_are_no_retries(tmp_path):
    be, asked = FakeBackend(_probe_env(MEMBERS)), []
    n = P.run_once(be, "me", nonces=V.NonceStore(tmp_path / "n.json"), trusted=TRUST,
                   measure_fn=lambda ip: asked.append(ip) or (1.0 if ip.endswith(".2") else None))
    assert n == 1 and asked == ["10.44.0.2", "10.44.0.3"]              # today's single pass, a silent peer is simply left out


def test_t7_the_overlay_going_away_after_the_first_retry_ends_the_retries(tmp_path):
    be, clk, up = FakeBackend(_probe_env(MEMBERS)), _Clock(), {"v": True}
    n, calls = _run(be, answers=lambda ip, t: 1.0 if ip.endswith(".2") else None, clk=clk, stop=_Stop(clk), tmp_path=tmp_path,
                    alive=lambda pid: up["v"], on_call=lambda k, alive: up.update(v=False) if k == 3 else None)
    assert [c[1] for c in calls] == ["10.44.0.2", "10.44.0.3", "10.44.0.3"] and n == 1       # first pass (2 peers) + ONE retry, then gone
    assert len(be.reports) == 1                                          # report 1 only


def test_a3_t1_the_retry_measure_gets_a_live_overlay_check_and_the_first_pass_does_not(tmp_path):
    be, clk, up, seen = FakeBackend(_probe_env(MEMBERS)), _Clock(), {"v": True}, []
    _n, calls = _run(be, answers=lambda ip, t: 1.0 if (ip.endswith(".2") or t >= 20) else None, clk=clk, stop=_Stop(clk),
                     tmp_path=tmp_path, alive=lambda pid: seen.append(pid) or up["v"])
    first, retry = calls[:2], calls[2:]                                  # first pass = both peers; peer-b answers from t=20, so 2 retries
    assert [c[1] for c in first] == ["10.44.0.2", "10.44.0.3"] and [c[2] for c in first] == [None, None]   # the first pass never gets alive
    assert len(retry) == 2 and all(callable(c[2]) for c in retry)                                          # every retry measure does
    seen.clear()
    assert retry[0][2]() is True and seen == [PID]                       # it asks about THIS plan
    up["v"] = False
    assert retry[0][2]() is False                                        # and it follows the overlay state


def test_t8_the_overlay_is_checked_before_the_first_pass_too(tmp_path):
    be, clk = FakeBackend(_probe_env(MEMBERS)), _Clock()
    n, calls = _run(be, answers=lambda ip, t: 1.0, clk=clk, stop=_Stop(clk), tmp_path=tmp_path, alive=lambda pid: False)
    assert n == 0 and calls == [] and be.reports == []


def test_t8b_the_overlay_check_gets_this_plans_id(tmp_path):
    be, clk, seen = FakeBackend(_probe_env(MEMBERS)), _Clock(), []
    _run(be, answers=lambda ip, t: 1.0, clk=clk, stop=_Stop(clk), tmp_path=tmp_path, alive=lambda pid: seen.append(pid) or True)
    assert seen and set(seen) == {PID}


def test_the_second_report_failing_is_logged_not_raised_and_not_retried(tmp_path):
    class Flaky(FakeBackend):
        def __call__(self, path, payload):
            if path == "/node_probe_report" and self.reports:
                raise RuntimeError("409 plan_state")
            return super().__call__(path, payload)

    be, clk = Flaky(_probe_env(MEMBERS)), _Clock()
    n, _calls = _run(be, answers=lambda ip, t: 1.0 if (ip.endswith(".2") or t >= 20) else None, clk=clk, stop=_Stop(clk), tmp_path=tmp_path)
    assert n == 1 and len(be.reports) == 1                               # report 1 stored; report 2 raised inside, swallowed


def test_t9_the_cadence_is_anchored_on_the_cycle_start(monkeypatch):
    clk, waits, cycles = _Clock(), [], []

    class S:
        def wait(self, timeout=None):
            waits.append(timeout)
            return len(waits) >= 4

    def fake_run_once(post, me, **kw):
        cycles.append(kw)
        clk.t += 200.0 if len(cycles) < 3 else 400.0                     # the third cycle overran INTERVAL_S

    monkeypatch.setattr(P, "run_once", fake_run_once)
    stop = S()
    P.loop(lambda path, payload: {}, "me", stop, clock=clk,
           post_dated=lambda path, payload: ({}, _date_at(int(time.time())), time.time()))
    assert waits == [300.0, 100.0, 100.0, 0.0]                           # never negative, never a hot loop for a cycle with no plan
    from meshembed_node.split_handoff import probe_overlay_alive
    assert all(k["overlay_alive"] is probe_overlay_alive and k["stop"] is stop for k in cycles)


def test_t10_icmp_rtts_is_bounded_even_when_strays_keep_arriving(monkeypatch):
    now = {"t": 0.0}

    def mono():
        now["t"] += 0.5
        return now["t"]

    monkeypatch.setattr(P, "time", types.SimpleNamespace(monotonic=mono))

    class Sock:
        n = 0

        def settimeout(self, t): pass

        def sendto(self, pkt, addr): pass

        def recvfrom(self, size):
            Sock.n += 1
            assert Sock.n < 1000, "unbounded: a stray reply held the echo past its timeout"
            return b"\x00" * 16, ("203.0.113.9", 0)                      # always another address

    assert P._icmp_rtts(Sock(), "10.44.0.2", 3, 2.0) == []
    assert Sock.n <= 3 * 6                                               # each echo ends once the (fake) clock passes TIMEOUT_S


def test_t11_the_window_and_margin_fit_inside_the_launchers_lease():
    from meshembed_node.split_launch import LEASE_S
    assert P.WINDOW_S + P.MARGIN_S <= LEASE_S


class _EchoSock:
    """A ping socket that answers every echo it was sent, with the matching seq and payload."""

    def __init__(self):
        self.sent = []

    def settimeout(self, t): pass

    def sendto(self, pkt, addr):
        self.sent.append(pkt)

    def recvfrom(self, size):
        pkt = self.sent[-1]
        seq = struct.unpack("!H", pkt[6:8])[0]
        return struct.pack("!BBHHH", 0, 0, 0, 0, seq) + pkt[8:], ("10.44.0.2", 0)


def test_t12_alive_turning_false_after_echo_2_sends_exactly_2_and_returns_partial_rtts():
    sock, asked = _EchoSock(), []

    def alive():
        asked.append(1)
        return len(asked) <= 2

    rtts = P._icmp_rtts(sock, "10.44.0.2", 5, 1.0, alive)
    assert len(sock.sent) == 2 and len(rtts) == 2


def test_t12b_alive_none_sends_all_five_as_today():
    sock = _EchoSock()
    assert len(P._icmp_rtts(sock, "10.44.0.2", 5, 1.0)) == 5 and len(sock.sent) == 5


def test_alive_false_stops_the_tcp_fallback_before_any_connect(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("a socket was opened after the overlay was gone")

    monkeypatch.setattr(P.socket, "socket", boom)
    assert P._tcp_rtts("10.44.0.2", 3, 0.5, alive=lambda: False) == []


def test_p2_the_lease_is_renewed_at_the_window_start_after_the_wait(tmp_path, monkeypatch):
    # P-2 / auditor C4: the fake wall ADVANCES with the waits; the renewal must be called with wall() >= start
    now = [0.0]
    be = FakeBackend(_probe_env(MEMBERS))
    expires = be.env["plan"]["expires_at"]
    issued = expires - P.PROBE_LIFETIME_S
    start = issued + P.PROBE_START_LEAD_S
    now[0] = float(issued)
    monkeypatch.setattr(P.time, "sleep", lambda s: now.__setitem__(0, now[0] + s))
    seen = []
    _ORIG_RUN_ONCE(be, "me", nonces=V.NonceStore(tmp_path / "n.json"), trusted=TRUST, overlay_up=lambda env: True,
                   measure_fn=lambda ip, **kw: 1.0, wall=lambda: now[0],
                   keep=lambda pid, stamp: seen.append(now[0]) or True,
                   post_dated=lambda path, payload: (be(path, payload), _date_at(int(now[0])), now[0]))
    assert seen and seen[0] >= start                              # the renewal is called once the wait has reached start



def test_p2_a_failed_renewal_at_start_measures_nothing_and_reports_nothing(tmp_path, monkeypatch):
    # P-2 fail closed: touch_keep returning False at the window start = do NOT measure this plan
    monkeypatch.setattr(P, "_daemon_keep", lambda pid, now: False)
    be, clk = FakeBackend(_probe_env(MEMBERS)), _Clock()
    _n, calls = _run(be, answers=lambda ip, t: None, clk=clk, stop=_Stop(clk), cost=0.0, tmp_path=tmp_path)
    assert calls == [] and be.reports == []


def test_p2_the_lease_is_renewed_again_inside_the_window_at_start_plus_90(tmp_path, monkeypatch):
    # P-2: a pending target keeps the retries running, so the second renewal happens inside the window (start + 90 s)
    calls = []
    monkeypatch.setattr(P, "_daemon_keep", lambda pid, now: calls.append((pid, now)) or True)
    be, clk = FakeBackend(_probe_env(ONE_PEER)), _Clock()
    _run(be, answers=lambda ip, t: None, clk=clk, stop=_Stop(clk), cost=5.0, tmp_path=tmp_path)
    assert len(calls) >= 2
    gap = calls[1][1] - calls[0][1]
    assert RENEW_GAP_LO <= gap <= RENEW_GAP_HI                  # due 90 s after the previous one, bounded by the loop's own timing


def test_p4_an_explicit_nonce_store_refuses_a_replayed_plan_during_the_wait(tmp_path):
    # P-4: the nonce is recorded at VERIFY time, before the wait; a second delivery of the same plan is refused as a replay
    store = V.NonceStore(tmp_path / "n.json")
    be, clk = FakeBackend(_probe_env(MEMBERS)), _Clock()
    first = P.run_once(be, "me", nonces=store, trusted=TRUST, measure_fn=lambda ip, **kw: 1.0,
                       clock=clk, wall=lambda: be.env["plan"]["expires_at"] - P.PROBE_LIFETIME_S)
    reports_after_first = len(be.reports)
    second = P.run_once(be, "me", nonces=store, trusted=TRUST, measure_fn=lambda ip, **kw: 1.0,
                        clock=clk, wall=lambda: be.env["plan"]["expires_at"] - P.PROBE_LIFETIME_S)
    assert first and second is None                              # the second delivery is refused before any measure
    assert len(be.reports) == reports_after_first                # and reports nothing new


RENEW_GAP_LO = P.RENEW_EVERY_S
RENEW_GAP_HI = P.RENEW_EVERY_S + P.RETRY_S + P.MEASURE_BOUND_S


def _dated(env_plan, date_hdr, arrived, seen):
    """The daemon's plan fetch: the plan AND the Date of the same response. Reports go through the plain post (FakeBackend)."""
    def fn(path, payload):
        seen.append(path)
        return ({"plan": env_plan}, date_hdr, arrived)
    return fn


def _date_at(ts):
    from email.utils import format_datetime
    from datetime import datetime, timezone
    return format_datetime(datetime.fromtimestamp(ts, tz=timezone.utc), usegmt=True)


def test_p3_a_missing_date_measures_nothing(tmp_path):
    be = FakeBackend(_probe_env(MEMBERS)); seen = []
    n = P.run_once(be, "me", nonces=V.NonceStore(tmp_path / "n.json"), trusted=TRUST, measure_fn=lambda ip, **kw: 1.0,
                   post_dated=_dated(be.env, None, time.time(), seen))
    assert n is None and be.reports == []


def test_p3_a_garbage_date_measures_nothing(tmp_path):
    be = FakeBackend(_probe_env(MEMBERS)); seen = []
    n = P.run_once(be, "me", nonces=V.NonceStore(tmp_path / "n.json"), trusted=TRUST, measure_fn=lambda ip, **kw: 1.0,
                   post_dated=_dated(be.env, "not a date", time.time(), seen))
    assert n is None and be.reports == []


def test_p3_a_non_utc_offset_counts_as_unparsable(tmp_path):
    be = FakeBackend(_probe_env(MEMBERS)); seen = []
    n = P.run_once(be, "me", nonces=V.NonceStore(tmp_path / "n.json"), trusted=TRUST, measure_fn=lambda ip, **kw: 1.0,
                   post_dated=_dated(be.env, "Mon, 14 Dec 2026 10:00:00 +0200", time.time(), seen))
    assert n is None and be.reports == []


def test_p3_a_skew_of_five_seconds_still_measures(tmp_path):
    be = FakeBackend(_probe_env(MEMBERS)); seen = []
    ts = int(time.time())
    n = P.run_once(be, "me", nonces=V.NonceStore(tmp_path / "n.json"), trusted=TRUST, measure_fn=lambda ip, **kw: 1.0,
                   post_dated=_dated(be.env, _date_at(ts), ts + 5.0, seen))
    assert n is not None and be.reports


def test_p3_a_skew_of_five_point_oh_one_seconds_skips_with_clock_skew(tmp_path):
    be = FakeBackend(_probe_env(MEMBERS)); seen = []
    ts = int(time.time())
    n = P.run_once(be, "me", nonces=V.NonceStore(tmp_path / "n.json"), trusted=TRUST, measure_fn=lambda ip, **kw: 1.0,
                   post_dated=_dated(be.env, _date_at(ts), ts + 5.01, seen))
    assert n is None and be.reports == []


def test_p3_the_report_post_never_asks_for_a_date(tmp_path):
    be = FakeBackend(_probe_env(MEMBERS)); seen = []
    P.run_once(be, "me", nonces=V.NonceStore(tmp_path / "n.json"), trusted=TRUST, measure_fn=lambda ip, **kw: 1.0,
               post_dated=_dated(be.env, _date_at(int(time.time())), time.time(), seen))
    assert seen == ["/node_probe_plan"]                          # only the plan fetch reads a Date


def test_p3_a_minus_six_second_skew_measures_nothing(tmp_path):
    be = FakeBackend(_probe_env(MEMBERS)); seen = []
    ts = int(time.time())
    n = P.run_once(be, "me", nonces=V.NonceStore(tmp_path / "n.json"), trusted=TRUST, measure_fn=lambda ip, **kw: 1.0,
                   post_dated=_dated(be.env, _date_at(ts), ts - 6.0, seen))
    assert n is None and be.reports == []


def test_p3_a_plus_zero_and_four_second_skews_measure(tmp_path):
    for skew in (0.0, 4.0):
        be = FakeBackend(_probe_env(MEMBERS)); seen = []
        ts = int(time.time())
        n = P.run_once(be, "me", nonces=V.NonceStore(tmp_path / f"n{skew}.json"), trusted=TRUST, measure_fn=lambda ip, **kw: 1.0,
                       post_dated=_dated(be.env, _date_at(ts), ts + skew, seen))
        assert n is not None and be.reports, skew


def test_p3_a_plus_0100_date_measures_nothing(tmp_path):
    be = FakeBackend(_probe_env(MEMBERS)); seen = []
    n = P.run_once(be, "me", nonces=V.NonceStore(tmp_path / "n.json"), trusted=TRUST, measure_fn=lambda ip, **kw: 1.0,
                   post_dated=_dated(be.env, "Mon, 14 Dec 2026 10:00:00 +0100", time.time(), seen))
    assert n is None and be.reports == []


def test_p3_the_skew_verdicts_are_distinct_codes():
    ts = 1_800_000_000.0
    assert P._clock_check(None, ts) == "clock_unknown"
    assert P._clock_check("garbage", ts) == "clock_unknown"
    assert P._clock_check(_date_at(int(ts)), ts + 6.0).startswith("clock_skew:")
    assert P._clock_check(_date_at(int(ts)), ts) == "ok"


def test_p3_no_dated_fetch_means_no_measure(tmp_path):
    # auditor-3 05:06:42Z: no post_dated must mean NO MEASURE, not a measure without the skew check
    be = FakeBackend(_probe_env(MEMBERS))
    n = _ORIG_RUN_ONCE(be, "me", nonces=V.NonceStore(tmp_path / "n.json"), trusted=TRUST, measure_fn=lambda ip, **kw: 1.0)
    assert n is None and be.reports == []


def test_p3_the_worker_thread_passes_the_dated_plan_fetch():
    # auditor-3 05:06:42Z (3): the daemon's probe thread must pass _post_dated, or nothing proves the clock check runs
    import ast
    src = (Path(P.__file__).parent / "worker.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    found = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and getattr(node.func, "attr", "") == "Thread":
            for kw in node.keywords:
                if kw.arg == "kwargs" and isinstance(kw.value, ast.Dict):
                    for k, v in zip(kw.value.keys, kw.value.values):
                        if isinstance(k, ast.Constant) and k.value == "post_dated":
                            found = any(isinstance(n, ast.Name) and n.id == "_post_dated" for n in ast.walk(v))
    assert found, "the probe thread must pass post_dated=lambda ...: _post_dated(...)"


def test_p3_post_dated_returns_the_body_the_date_header_and_the_arrival_time(monkeypatch):
    # the worker's dated twin: same request, returns (json, Date header, arrival time)
    from meshembed_node import worker as W

    class _Resp:
        headers = {"Date": "Mon, 14 Dec 2026 10:00:00 GMT"}

        def json(self):
            return {"plan": "x"}

        def raise_for_status(self):
            return None

    monkeypatch.setattr(W.requests, "post", lambda *a, **kw: _Resp())
    body, date, arrived = W._post_dated("http://b", "/node_probe_plan", {"node_id": "me"}, "k")
    assert body == {"plan": "x"} and date == "Mon, 14 Dec 2026 10:00:00 GMT" and isinstance(arrived, float)


def test_p3_the_daemon_loop_requires_post_dated_with_no_default():
    # auditor 05:08:46Z (a): the daemon entry cannot be called without the dated plan fetch
    import inspect
    sig = inspect.signature(P.loop)
    assert sig.parameters["post_dated"].default is inspect.Parameter.empty


def test_c1_a_drain_during_the_wait_means_no_overlay_request(tmp_path):
    # C1 (auditor 05:11:44Z): a drain set during the wait returns before any overlay request
    import threading
    ev = threading.Event(); ev.set()
    be = FakeBackend(_probe_env(MEMBERS)); ups = []
    n = _ORIG_RUN_ONCE(be, "me", nonces=V.NonceStore(tmp_path / "n.json"), trusted=TRUST, overlay_up=lambda env: ups.append(env) or True,
                       measure_fn=lambda ip, **kw: 1.0, stop=ev, post_dated=lambda path, payload: (be(path, payload), _date_at(int(time.time())), time.time()))
    assert n is None and ups == [] and be.reports == []


def test_c2_a_redelivery_after_the_window_never_asks_the_launcher_on_the_daemon_path(tmp_path):
    # C2 (auditor 05:11:44Z): the daemon path (no store: _NoNonces) must not ask the launcher for a passed window
    be = FakeBackend(_probe_env(MEMBERS)); ups = []
    env_expires = be.env["plan"]["expires_at"]
    past = env_expires - P.PROBE_LIFETIME_S + P.PROBE_START_LEAD_S + P.WINDOW_S + 60       # 60 s after the window closed
    n = _ORIG_RUN_ONCE(be, "me", nonces=None, trusted=TRUST, overlay_up=lambda env: ups.append(env) or True,
                       measure_fn=lambda ip, **kw: 1.0, wall=lambda: past,
                       post_dated=lambda path, payload: (be(path, payload), _date_at(int(past)), past))
    assert n is None and ups == [] and be.reports == []


def test_lease_is_fresh_at_every_second_of_the_window_with_the_real_launcher_check(tmp_path, monkeypatch):
    # auditor C4(a): the REAL touch_keep (the daemon's writer) and the REAL split_launch.lease_fresh (the launcher's check),
    # stamped the way run_once stamps them: at start and at start + 90 s. Fresh at every second of [start, start + WINDOW_S + MARGIN_S].
    import os
    from meshembed_node import split_handoff as H
    from meshembed_node import split_launch as L
    keep = tmp_path / "split-keep"
    pid = "sp-probe0000000000000000000"
    expires = 1_800_000_000 + P.PROBE_LIFETIME_S
    start = (expires - P.PROBE_LIFETIME_S) + P.PROBE_START_LEAD_S
    uid = os.getuid()
    # one stamp per plan (touch_keep overwrites): each second is checked against the stamp that was current THEN
    H.touch_keep(pid, start, path=keep)
    for now in range(int(start), int(start + P.RENEW_EVERY_S)):
        assert L.lease_fresh(keep, uid, pid, float(now)), now
    H.touch_keep(pid, start + P.RENEW_EVERY_S, path=keep)
    for now in range(int(start + P.RENEW_EVERY_S), int(start + P.WINDOW_S + P.MARGIN_S) + 1):
        assert L.lease_fresh(keep, uid, pid, float(now)), now
    assert L.LEASE_S == 180                                      # the launcher's bound the test is written against


def test_c2_the_passed_check_is_the_auditors_formula():
    # C2 (auditor 05:13:03Z): the window-passed check is start + WINDOW_S - MEASURE_BOUND_S
    src = (Path(P.__file__)).read_text(encoding="utf-8")
    assert "wall() > start + WINDOW_S - MEASURE_BOUND_S" in src


def test_c1b_a_drain_set_with_no_wait_still_measures_nothing(tmp_path):
    # auditor 05:16:28Z (2): the overlay is already up after start (no wait ran), a drain is set: no renewal, no measure, no report
    import threading
    ev = threading.Event(); ev.set()
    be = FakeBackend(_probe_env(MEMBERS))
    expires = be.env["plan"]["expires_at"]
    issued = expires - P.PROBE_LIFETIME_S
    t_now = float(issued + P.PROBE_START_LEAD_S + 5)                 # inside the window, after start: no wait
    renewals, measured = [], []
    n = _ORIG_RUN_ONCE(be, "me", nonces=V.NonceStore(tmp_path / "n.json"), trusted=TRUST, overlay_up=lambda env: True,
                       measure_fn=lambda ip, **kw: measured.append(ip) or 1.0, wall=lambda: t_now, stop=ev,
                       keep=lambda pid, stamp: renewals.append(stamp) or True,
                       post_dated=lambda path, payload: (be(path, payload), _date_at(int(t_now)), t_now))
    assert n is None and renewals == [] and measured == [] and be.reports == []


def test_p2_b_the_real_lease_along_the_stamps_run_once_wrote(tmp_path, monkeypatch):
    # auditor 05:16:03Z / 05:16:28Z (1b): run_once drives the REAL touch_keep into a tmp split-keep; the REAL lease_fresh is checked
    # at every second of [start, start + WINDOW_S + MARGIN_S] against the file content run_once actually left there at that time.
    import os, shutil
    from meshembed_node import split_handoff as H
    from meshembed_node import split_launch as L
    now = [0.0]
    be = FakeBackend(_probe_env(MEMBERS))
    expires = be.env["plan"]["expires_at"]
    issued = expires - P.PROBE_LIFETIME_S
    start = issued + P.PROBE_START_LEAD_S
    now[0] = float(issued)
    monkeypatch.setattr(P.time, "sleep", lambda s: now.__setitem__(0, now[0] + s))
    keep_path = tmp_path / "split-keep"
    snaps = []                                           # (fake wall at the call, the file content after the real touch)

    def keep(pid, stamp):
        ok = H.touch_keep(pid, stamp, path=keep_path)
        snaps.append((now[0], keep_path.read_bytes()))
        return ok
    pid = be.env["plan"]["plan_id"]
    _ORIG_RUN_ONCE(be, "me", nonces=V.NonceStore(tmp_path / "n.json"), trusted=TRUST, overlay_up=lambda env: True,
                   measure_fn=lambda ip, **kw: 1.0, wall=lambda: now[0], keep=keep,
                   post_dated=lambda path, payload: (be(path, payload), _date_at(int(now[0])), now[0]))
    assert snaps, "run_once must renew the lease"
    uid = os.getuid()
    for t in range(int(start), int(start + P.WINDOW_S + P.MARGIN_S) + 1):
        # the file content in force at second t: the last renewal run_once made at or before t
        in_force = [b for (at, b) in snaps if at <= t]
        assert in_force, t
        probe_copy = tmp_path / f"copy-{t}"
        probe_copy.write_bytes(in_force[-1])
        os.chmod(probe_copy, 0o600)
        assert L.lease_fresh(probe_copy, uid, pid, float(t)), t
        probe_copy.unlink()


def test_c1c_a_drain_set_before_the_overlay_request_asks_the_launcher_nothing(tmp_path):
    # auditor-3 05:19:37Z (LOW): fetched after start - 10 (no pre-wait) with a drain already set = no launcher request
    import threading
    ev = threading.Event(); ev.set()
    be = FakeBackend(_probe_env(MEMBERS))
    expires = be.env["plan"]["expires_at"]
    t_now = float(expires - P.PROBE_LIFETIME_S + P.PROBE_START_LEAD_S + 5)
    ups = []
    n = _ORIG_RUN_ONCE(be, "me", nonces=V.NonceStore(tmp_path / "n.json"), trusted=TRUST, overlay_up=lambda env: ups.append(env) or True,
                       measure_fn=lambda ip, **kw: 1.0, wall=lambda: t_now, stop=ev,
                       post_dated=lambda path, payload: (be(path, payload), _date_at(int(t_now)), t_now))
    assert n is None and ups == []
