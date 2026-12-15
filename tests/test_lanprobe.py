"""WG-ALWAYS P1 (auditor GO 2026-12-09T07:41:48Z), node half: a same-LAN RTT probe WITHOUT the tunnel.
kind "lanprobe": members are ONLY {node_id, lan_addr} (RFC1918, never the overlay); measured over the unprivileged ICMP
socket only (never TCP); the root launcher and the overlay are never involved; a host without the socket does not advertise it."""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import socket
import time
from pathlib import Path

import pytest

from meshembed_node import probe as P
from meshembed_node import split_handoff as H
from meshembed_node import split_plan_verify as V

pytestmark = pytest.mark.unit

GOLD = json.loads((Path(__file__).parent / "fixtures" / "split_plan_golden.json").read_text())
TRUST = {"v1": GOLD["public_key_b64"]}
PID = "sp-lanprobe00000000000000000"


def _env(members, *, lifetime=600, nonce="cd" * 16, **over):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    k = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(GOLD["seed_hex"]))
    body = {"v": 3, "type": "meshembed.split_plan", "kind": "lanprobe", "plan_id": PID, "job_id": None, "model_sha": None,
            "coordinator": None, "members": [{"node_id": n, "lan_addr": a} for n, a in members],
            "expires_at": int(time.time()) + lifetime, "nonce": nonce, "n_layer": None, "ngl": None, "ts": None}
    body.update(over)
    return {"plan": body, "sig": base64.b64encode(k.sign(V.canonical(body))).decode(), "kid": "v1"}


MEMBERS = [("me", "192.168.1.10"), ("peer-a", "192.168.1.11"), ("peer-b", "192.168.1.12")]


class FakeBackend:
    def __init__(self, env):
        self.env, self.reports = env, []

    def __call__(self, path, payload):
        if path == "/node_probe_plan":
            return {"plan": self.env}
        assert path == "/node_probe_report"
        self.reports.append(payload)
        return {"ok": True, "stored": len(payload["results"])}


def _store(tmp_path):
    return V.NonceStore(tmp_path / "n.json")


def test_a_lanprobe_plan_verifies_for_its_members(tmp_path):
    body = V.verify_plan(_env(MEMBERS), "me", nonces=_store(tmp_path), trusted=TRUST)
    assert body["kind"] == "lanprobe"
    with pytest.raises(V.PlanRejected, match="plan_not_for_this_node"):
        V.verify_plan(_env(MEMBERS, nonce="ef" * 16), "stranger", nonces=_store(tmp_path), trusted=TRUST)


@pytest.mark.parametrize("members,code", [
    ([("me", "8.8.8.8"), ("p", "192.168.1.2")], "plan_schema_member_lan_addr"),               # a public address
    ([("me", "10.44.0.1"), ("p", "192.168.1.2")], "plan_schema_member_lan_addr"),             # the overlay is not a LAN address
    ([("me", "127.0.0.1"), ("p", "192.168.1.2")], "plan_schema_member_lan_addr"),
    ([("me", "169.254.1.1"), ("p", "192.168.1.2")], "plan_schema_member_lan_addr"),
    ([("me", "192.168.001.010"), ("p", "192.168.1.2")], "plan_schema_member_lan_addr"),       # not canonical
    ([("me", "192.168.1.2"), ("p", "192.168.1.2")], "plan_schema_member_lan_addr"),           # a repeated address
    ([("me", "192.168.1.2")], "plan_schema_members"),                                         # a pair needs two
    ([("me", "192.168.1.2"), ("me", "192.168.1.3")], "plan_schema_member_node"),
])
def test_the_closed_schema_refuses_bad_lan_members(tmp_path, members, code):
    with pytest.raises(V.PlanRejected, match=code):
        V.verify_plan(_env(members), "me", nonces=_store(tmp_path), trusted=TRUST)


@pytest.mark.parametrize("extra", [{"overlay_ip": "10.44.0.1"}, {"wg_pubkey": "A" * 43 + "="}, {"endpoint": None}, {"layers": None}])
def test_a_member_carries_nothing_but_node_id_and_lan_addr(tmp_path, extra):
    env = _env(MEMBERS)
    env["plan"]["members"][1].update(extra)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    k = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(GOLD["seed_hex"]))
    env["sig"] = base64.b64encode(k.sign(V.canonical(env["plan"]))).decode()
    with pytest.raises(V.PlanRejected, match="plan_schema_member_keys"):
        V.verify_plan(env, "me", nonces=_store(tmp_path), trusted=TRUST)


@pytest.mark.parametrize("over", [{"job_id": "job-1"}, {"coordinator": "me"}, {"model_sha": "0" * 64},
                                  {"n_layer": 3}, {"ngl": 1}, {"ts": [1]}])
def test_the_other_body_fields_must_be_null(tmp_path, over):
    with pytest.raises(V.PlanRejected, match="plan_schema_lanprobe_fields"):
        V.verify_plan(_env(MEMBERS, **over), "me", nonces=_store(tmp_path), trusted=TRUST)


def test_expiry_signature_and_lifetime_still_apply(tmp_path):
    with pytest.raises(V.PlanRejected, match="plan_expired"):
        V.verify_plan(_env(MEMBERS, lifetime=-5), "me", nonces=_store(tmp_path), trusted=TRUST)
    env = _env(MEMBERS, nonce="aa" * 16)
    env["plan"]["members"][1]["lan_addr"] = "192.168.1.99"                                    # tampered after signing
    with pytest.raises(V.PlanRejected, match="plan_signature_invalid"):
        V.verify_plan(env, "me", nonces=_store(tmp_path), trusted=TRUST)
    with pytest.raises(V.PlanRejected, match="plan_lifetime_too_long"):
        V.verify_plan(_env(MEMBERS, lifetime=V.MAX_LIFETIME_S + 100, nonce="bb" * 16), "me", nonces=_store(tmp_path), trusted=TRUST)


@pytest.fixture(autouse=True)
def _dated_fetch_by_default(monkeypatch):
    # P-3 (see test_probe.py): a run without a dated plan fetch measures nothing; these tests get a good dated fetch
    orig = P.run_once

    def _dated(post):
        return lambda path, payload: (post(path, payload), time.strftime("%a, %d %b %Y %H:%M:%S GMT", time.gmtime()), time.time())

    def wrapped(post, my_node_id, *a, post_dated=None, **kw):
        return orig(post, my_node_id, *a, post_dated=post_dated or _dated(post), **kw)
    monkeypatch.setattr(P, "run_once", wrapped)


def test_run_once_on_a_lanprobe_never_brings_up_an_overlay_nor_uses_the_overlay_measure(tmp_path):
    be, lan, up, ov = FakeBackend(_env(MEMBERS)), [], [], []
    n = P.run_once(be, "me", nonces=_store(tmp_path), trusted=TRUST, overlay_up=lambda env: up.append(env) or True,
                   overlay_alive=lambda pid: up.append(pid) or True, measure_fn=lambda ip, **k: ov.append(ip) or 9.9,
                   lan_measure_fn=lambda ip: lan.append(ip) or 0.5, lan_addr_fn=lambda: "192.168.1.10")
    assert n == 2 and lan == ["192.168.1.11", "192.168.1.12"]
    assert up == [] and ov == []                                     # the launcher / overlay and the overlay measure: never
    assert be.reports[0]["plan_id"] == PID and be.reports[0]["results"][0] == {"peer_node_id": "peer-a", "rtt_ms": 0.5}


def test_run_lan_once_reports_numbers_only_and_skips_self_and_own_address():
    be, asked = FakeBackend(None), []
    body = _env(MEMBERS)["plan"]
    n = P.run_lan_once(body, be, "me", measure_fn=lambda ip: asked.append(ip) or 0.42, my_lan_addr="192.168.1.10")
    assert n == 2 and asked == ["192.168.1.11", "192.168.1.12"]
    assert be.reports == [{"node_id": "me", "plan_id": PID, "results": [{"peer_node_id": "peer-a", "rtt_ms": 0.42},
                                                                       {"peer_node_id": "peer-b", "rtt_ms": 0.42}]}]
    # a peer whose address equals this host's own is never pinged (it would answer from the local stack)
    be2, asked2 = FakeBackend(None), []
    body2 = _env([("me", "192.168.1.10"), ("peer-a", "192.168.1.10x".replace("x", "1"))])["plan"]
    P.run_lan_once(body2, be2, "me", measure_fn=lambda ip: asked2.append(ip) or 1.0, my_lan_addr="192.168.1.101")
    assert asked2 == []


def test_run_lan_once_reports_nothing_when_nobody_answers():
    be = FakeBackend(None)
    assert P.run_lan_once(_env(MEMBERS)["plan"], be, "me", measure_fn=lambda ip: None) == 0
    assert be.reports == []


def test_measure_lan_is_icmp_only_never_tcp(monkeypatch):
    def boom(*a, **k):
        raise AssertionError("the TCP fallback must never run for a LAN probe")
    monkeypatch.setattr(P, "_tcp_rtts", boom)
    assert P.measure_lan("192.168.1.11", icmp_socket=lambda: None) is None          # no ICMP socket: no number, no connect()
    real = socket.socket
    monkeypatch.setattr(socket, "socket", lambda *a, **k: (_ for _ in ()).throw(AssertionError("no raw socket may be opened")))
    assert P.measure_lan("192.168.1.11", icmp_socket=lambda: None) is None
    monkeypatch.setattr(socket, "socket", real)


def test_measure_lan_uses_the_icmp_helper_and_the_median(monkeypatch):
    class S:
        closed = False

        def close(self):
            S.closed = True
    monkeypatch.setattr(P, "_icmp_rtts", lambda sock, ip, n, timeout, alive: [3.0, 1.0, 2.0])
    assert P.measure_lan("192.168.1.11", icmp_socket=lambda: S()) == 2.0 and S.closed


def test_lan_probe_is_advertised_only_with_a_lan_address_and_an_icmp_socket(monkeypatch):
    monkeypatch.setattr(H, "_local_ipv4s", lambda: set())
    H.set_observed(None)
    monkeypatch.setattr(H, "_primary_lan", lambda: "192.168.1.10")
    monkeypatch.setattr(P, "icmp_available", lambda: True)
    assert H.reachability() == {"public_addr": False, "lan_addr": "192.168.1.10", "lan_probe": True, "overlay_persist": True}
    monkeypatch.setattr(P, "icmp_available", lambda: False)                          # e.g. ping_group_range "1 0" (187)
    assert H.reachability() == {"public_addr": False, "lan_addr": "192.168.1.10", "overlay_persist": True}
    monkeypatch.setattr(P, "icmp_available", lambda: True)
    monkeypatch.setattr(H, "_primary_lan", lambda: None)                              # no LAN address: nothing to probe
    assert "lan_probe" not in H.reachability()


def test_the_kind_is_known_to_this_verifier():
    assert "lanprobe" in V.KINDS and {"primary", "twin", "probe", "serve"} <= set(V.KINDS)


FX = Path(__file__).parent / "fixtures"
LAN_GOLD = json.loads((FX / "split_plan_lanprobe_golden.json").read_text())


def test_the_lanprobe_golden_verifies_and_is_the_shared_copy(tmp_path):
    env = LAN_GOLD["envelope"]
    assert V.canonical(env["plan"]).decode() == LAN_GOLD["canonical"]
    body = V.verify_plan(env, "node-dell", now=LAN_GOLD["verify_at"], nonces=_store(tmp_path), trusted={"v1": LAN_GOLD["public_key_b64"]})
    assert [m["lan_addr"] for m in body["members"]] == ["192.168.1.10", "192.168.1.11"]
    shared = Path(__file__).resolve().parents[2] / "shared" / "split_plan_lanprobe_golden.json"
    assert shared.read_bytes() == (FX / "split_plan_lanprobe_golden.json").read_bytes()


def test_the_v0_3_81rc1_verifier_refuses_a_lanprobe_plan():
    """Every node before this release refuses the kind on its closed header check, which is why the backend hands it only to a
    node that advertises split.lan_probe."""
    src = FX / "split_plan_verify_v0_3_81rc1.py"
    spec = importlib.util.spec_from_file_location("old_split_plan_verify_lan", src)
    old = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(old)
    with pytest.raises(old.PlanRejected, match="plan_schema_header"):
        old.validate_body(LAN_GOLD["envelope"]["plan"])
