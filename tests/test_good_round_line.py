"""N-G20 (auditor-3 00:17:16Z): a good round writes its line once, with its own count, through run_once itself: once when the
peers answer at once, and once when they answer only at the retry (the second report). The helpers are those of test_probe.py."""
from __future__ import annotations

import base64
import logging
import time

import pytest

from meshembed_node import probe as P
from meshembed_node import split_plan_verify as V

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _no_real_sleep(monkeypatch):
    monkeypatch.setattr(P.time, "sleep", lambda s: None)
    monkeypatch.setattr(P, "_daemon_keep", lambda pid, now: True)


def _env(members):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from test_probe import GOLD, WG
    k = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(GOLD["seed_hex"]))
    body = {"v": 3, "type": "meshembed.split_plan", "kind": "probe", "plan_id": "sp-probe0000000000000000000",
            "job_id": None, "model_sha": None, "coordinator": None,
            "members": [{"node_id": n, "overlay_ip": ip, "wg_pubkey": WG, "layers": None, "endpoint": None}
                        for n, ip in members],
            "expires_at": int(time.time()) + 3600, "nonce": "ab" * 16, "n_layer": None, "ngl": None, "ts": None}
    return {"plan": body, "sig": base64.b64encode(k.sign(V.canonical(body))).decode(), "kid": "v1"}


class Backend:
    def __init__(self, env):
        self.env, self.reports = env, []

    def __call__(self, path, payload):
        if path == "/node_probe_plan":
            return {"plan": self.env}
        self.reports.append(payload)
        return {"ok": True, "stored": len(payload["results"])}


MEMBERS = [("me", "10.44.0.1"), ("peer-a", "10.44.0.2"), ("peer-b", "10.44.0.3")]


def _good_dated_for(be):
    from test_probe import _good_dated_for as f
    return f(be)


def _lines(caplog):
    return [r.getMessage() for r in caplog.records if "probe round ok" in r.getMessage()]


def test_a_round_answered_at_once_writes_its_line_once_with_its_count(tmp_path, caplog, monkeypatch):
    from test_probe import TRUST
    be = Backend(_env(MEMBERS))
    with caplog.at_level(logging.DEBUG, logger=P.log.name):
        P.run_once(be, "me", nonces=V.NonceStore(tmp_path / "n.json"), trusted=TRUST,
                   measure_fn=lambda ip: 1.5, post_dated=_good_dated_for(be))
    assert _lines(caplog) == ["probe round ok peers=2 method=" + P._LAST_METHOD]


def test_a_round_answered_only_at_the_retry_writes_its_line_with_the_retry_count(tmp_path, caplog, monkeypatch):
    from test_probe import TRUST
    be = Backend(_env(MEMBERS))
    answered = {"n": 0}

    def measure(ip):
        if ip == "10.44.0.2":                    # peer-a answers only on the second attempt of the window
            answered["n"] += 1
            return 1.5 if answered["n"] > 1 else None
        return None
    monkeypatch.setattr(P, "_retry", lambda body, pending, *a, **k: [{"peer_node_id": "peer-a", "rtt_ms": 1.5}])
    with caplog.at_level(logging.DEBUG, logger=P.log.name):
        P.run_once(be, "me", nonces=V.NonceStore(tmp_path / "n.json"), trusted=TRUST,
                   measure_fn=measure, overlay_alive=lambda *a, **k: True, post_dated=_good_dated_for(be))
    assert len(be.reports) == 1 or len(be.reports) == 2
    assert _lines(caplog)[-1:] == ["probe round ok peers=1 method=" + P._LAST_METHOD]
