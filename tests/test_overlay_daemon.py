"""WG-ALWAYS P2, daemon half: the standing-overlay plan is fetched, verified (kind overlay only) and handed to the root launcher
ONCE per plan id by its own path: no lease entry, never in _HANDLED, so owner-reclaim never releases it; its ids are persisted so a
revocation is still relayed after a restart."""
from __future__ import annotations

import json
import os
import time

import pytest

from meshembed_node import probe as P
from meshembed_node import split_handoff as H
from meshembed_node import split_plan_verify as V
from test_overlay_standing import _overlay_env
from test_split_launch import TRUST, _env

pytestmark = pytest.mark.unit


@pytest.fixture
def d(tmp_path, monkeypatch):
    monkeypatch.setenv("MESHEMBED_ENABLE_SPLIT", "1")
    H._HANDLED.clear()
    H._OVERLAY_HANDED.clear()
    H._RECLAIMED.clear()
    yield {"req": tmp_path / "split-request", "state": tmp_path / "state", "ids": tmp_path / "ids", "tmp": tmp_path}
    H._RECLAIMED.clear()                                              # the reclaim test sets module state: leave none behind
    H._OVERLAY_HANDED.clear()
    H._HANDLED.clear()


def _hand(d, env, **kw):
    return H.hand_overlay(env, "me", path=d["req"], state_dir=d["state"], trusted=TRUST, ids_path=d["ids"], **kw)


def test_an_overlay_plan_is_handed_once_without_a_lease_and_outside_handled(d):
    env = _overlay_env()
    assert _hand(d, env) == env["plan"]["plan_id"]
    assert json.loads(d["req"].read_text()) == env and oct(d["req"].stat().st_mode & 0o777) == "0o600"
    assert not (d["tmp"] / "split-keep").exists()                    # no SO-2 lease entry: the launcher does not lease it
    assert env["plan"]["plan_id"] not in H._HANDLED                  # so the owner-reclaim never sees it as a handed plan
    d["req"].unlink()                                                # the launcher consumed it
    assert _hand(d, env) is None and not d["req"].exists()           # never twice for the same plan id


def test_only_kind_overlay_and_only_a_genuine_plan(d):
    assert _hand(d, _overlay_env(kind="probe", pid="sp-probe00000000000000000z", lifetime=3600)) is None
    forged = _overlay_env(pid="sp-overlay0000000000000000f1")
    forged["plan"]["members"][1]["overlay_ip"] = "10.44.0.99"
    assert _hand(d, forged) is None
    assert _hand(d, _overlay_env(members=(("x", "10.44.0.7"), ("y", "10.44.0.8")), pid="sp-overlay0000000000000000f2")) is None   # not me
    assert _hand(d, _overlay_env(lifetime=-5, pid="sp-overlay0000000000000000f3")) is None                                        # expired
    assert not d["req"].exists()
    assert _hand(d, None) is None and _hand(d, {"junk": 1}) is None


def test_a_pending_request_is_never_overwritten_and_the_plan_is_retried(d):
    d["req"].write_text('{"pending": 1}')
    os.chmod(d["req"], 0o600)
    env = _overlay_env()
    assert _hand(d, env) is None and d["req"].read_text() == '{"pending": 1}'
    assert env["plan"]["plan_id"] not in H._OVERLAY_HANDED
    d["req"].unlink()
    assert _hand(d, env) == env["plan"]["plan_id"]


def test_a_plan_the_launcher_already_runs_is_known_not_rehanded(d):
    env = _overlay_env()
    d["state"].mkdir()
    (d["state"] / "applied.json").write_text(json.dumps({"plan_id": env["plan"]["plan_id"], "expires_at": env["plan"]["expires_at"],
                                                         "kind": "overlay"}))
    assert _hand(d, env) is None and not d["req"].exists()
    assert env["plan"]["plan_id"] in H._OVERLAY_HANDED


def test_owner_reclaim_never_releases_the_standing_overlay(d):
    env = _overlay_env()
    d["state"].mkdir()
    (d["state"] / "applied.json").write_text(json.dumps({"plan_id": env["plan"]["plan_id"], "expires_at": env["plan"]["expires_at"],
                                                         "kind": "overlay"}))
    rv = d["tmp"] / "split-revoke"
    assert H.reclaim_for_owner("power", path=rv, request=d["req"], state_dir=d["state"], record=d["tmp"] / "rec") is None
    assert not rv.exists()
    # a pending overlay request is not withdrawn either
    d["state"].joinpath("applied.json").write_text("{}")
    d["req"].write_text(json.dumps(env))
    os.chmod(d["req"], 0o600)
    assert H.reclaim_for_owner("power", path=rv, request=d["req"], state_dir=d["state"], record=d["tmp"] / "rec") is None
    assert d["req"].exists() and not rv.exists()
    # negative control: a split plan applied by the launcher IS released for the owner
    d["state"].joinpath("applied.json").write_text(json.dumps({"plan_id": "sp-split-1", "expires_at": int(time.time()) + 600}))
    d["req"].unlink()
    assert H.reclaim_for_owner("power", path=rv, request=d["req"], state_dir=d["state"], record=d["tmp"] / "rec") == "sp-split-1"


def test_a_revocation_of_a_handed_overlay_plan_is_relayed_once_even_after_a_restart(d):
    env = _overlay_env()
    assert _hand(d, env) == env["plan"]["plan_id"]
    rv = d["tmp"] / "split-revoke"
    H._OVERLAY_HANDED.clear()                                         # a daemon restart: memory is empty, the ids file remains
    assert H.relay_revocations(["sp-not-mine"], path=rv, state_dir=d["state"], ids_path=d["ids"]) is None and not rv.exists()
    assert H.relay_revocations(["sp-not-mine", env["plan"]["plan_id"]], path=rv, state_dir=d["state"], ids_path=d["ids"]) == env["plan"]["plan_id"]
    assert json.loads(rv.read_text()) == {"plan_id": env["plan"]["plan_id"]}


def test_the_overlay_ids_file_is_private_bounded_and_pruned(d):
    now = time.time()
    ids = {f"sp-{i}": int(now) + 600 + i for i in range(12)}
    ids["sp-old"] = int(now) - 10 * 3600
    H._overlay_ids_save(ids, path=d["ids"])
    assert oct(d["ids"].stat().st_mode & 0o777) == "0o600"
    got = H._overlay_ids_load(path=d["ids"], now=now)
    assert len(got) == H.OVERLAY_IDS_MAX and "sp-old" not in got


def test_the_daemon_cycle_asks_the_backend_and_hands_the_plan(d, monkeypatch):
    env = _overlay_env()
    asked = []

    def post(path, payload):
        asked.append((path, payload))
        return {"plan": None, "overlay_plan": env}
    handed = []
    assert P.overlay_cycle(post, "me", hand=lambda e, nid: handed.append((e, nid)) or e["plan"]["plan_id"]) == env["plan"]["plan_id"]
    assert asked == [("/node_probe_plan", {"node_id": "me", "want": "overlay"})] and handed == [(env, "me")]   # PROBE-ROUTE-INTENT: the fetch says what it wants
    assert P.overlay_cycle(lambda p, b: {"plan": None}, "me") is None and P.overlay_cycle(lambda p, b: {"plan": _overlay_env()}, "me", hand=lambda e, n: "x") is None   # a probe plan is not an overlay plan
    assert P.overlay_cycle(lambda p, b: (_ for _ in ()).throw(RuntimeError("404")), "me") is None      # a backend without it: quiet


def test_the_node_advertises_overlay_persist(monkeypatch):
    monkeypatch.setattr(H, "_local_ipv4s", lambda: set())
    monkeypatch.setattr(H, "_primary_lan", lambda: None)
    H.set_observed(None)
    assert H.reachability()["overlay_persist"] is True


def test_the_daemon_forwards_only_a_well_formed_overlay_block(tmp_path, monkeypatch):
    monkeypatch.setenv("MESHEMBED_ENABLE_SPLIT", "1")
    monkeypatch.setattr(H, "reachability", lambda: {})
    good = {"state": "up", "peers": 3, "peers_seen": 2, "expires_at": 1_800_000_000}
    (tmp_path / "ready.json").write_text(json.dumps({"ready": True, "code": "ok", "overlay": dict(good, wg_pubkey="K" * 43 + "=", endpoint="1.2.3.4:51820")}))
    assert H.ready(tmp_path)["overlay"] == good                                  # unknown keys are dropped, never forwarded
    for bad in ({**good, "state": "weird"}, {**good, "peers": -1}, {**good, "peers": 65}, {**good, "peers_seen": True},
                {**good, "expires_at": "x"}, {"state": "up"}, "up", None):
        (tmp_path / "ready.json").write_text(json.dumps({"ready": True, "code": "ok", "overlay": bad}))
        assert "overlay" not in H.ready(tmp_path), bad


def test_a_422_to_the_new_field_asks_once_more_in_the_old_form():
    """PROBE-ROUTE-INTENT: an older backend answers 422 to the extra key; the overlay plan is still asked for, once, in the old form."""
    env = _overlay_env()

    class _Resp:
        status_code = 422

    class _Http422(Exception):
        def __init__(self):
            super().__init__("422")
            self.response = _Resp()

    calls = []

    def post(path, body):
        calls.append(body)
        if "want" in body:
            raise _Http422()
        return {"plan": None, "overlay_plan": env}
    handed = []
    assert P.overlay_cycle(post, "me", hand=lambda e, n: handed.append(n) or "x") == "x"
    assert calls == [{"node_id": "me", "want": "overlay"}, {"node_id": "me"}] and handed == ["me"]


def test_another_error_is_not_retried_and_the_cycle_stays_quiet():
    calls = []

    def post(path, body):
        calls.append(body)
        err = Exception("500")
        err.response = type("R", (), {"status_code": 500})()
        raise err
    assert P.overlay_cycle(post, "me") is None
    assert calls == [{"node_id": "me", "want": "overlay"}]
