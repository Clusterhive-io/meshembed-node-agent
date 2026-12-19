"""STAGE-ROLE contract r9 tests (c1-c19 with the c18 cases a-g). Real Ed25519 signatures through the node's verifier."""
import base64
import json

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from meshembed_node import split_plan_verify as V
from meshembed_node import stage_role as S

pytestmark = pytest.mark.unit
NOW = 1_800_000_000.0
ROLE = "stage"
RS = "rs-digest-1"


def _keys():
    k = Ed25519PrivateKey.generate()
    pub = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return k, {"kid1": base64.b64encode(pub).decode()}


def _body(expires_at=int(NOW) + 3600, plan_id="p1", coord="coord", me="stage-a", runtime_set=RS,
          coord_ip="10.44.0.10", me_ip="10.44.0.11", members=None):
    mem = members if members is not None else [
        {"node_id": coord, "overlay_ip": coord_ip}, {"node_id": me, "overlay_ip": me_ip}]
    return {"v": 3, "type": "meshembed.split_plan", "kind": "serve", "plan_id": plan_id, "model_sha": "a" * 64,
            "coordinator": coord, "members": mem, "expires_at": expires_at, "nonce": "n-" + plan_id,
            "runtime_set": runtime_set, "n_layer": 4, "ngl": 0, "ts": [1], "job_id": None}


def _env(key, body, kid="kid1"):
    sig = base64.b64encode(key.sign(V.canonical(body))).decode()
    return json.dumps({"plan": body, "sig": sig, "kid": kid}).encode()


@pytest.fixture(autouse=True)
def _schema_stub(monkeypatch, request):
    # the stage-rule tests stub the closed schema; the golden and parity tests run the REAL validate_body (c19, auditor-3 T1)
    if "unstubbed" in request.node.name:
        return
    monkeypatch.setattr(V, "validate_body", lambda body: None)


def _d(env, keys, **kw):
    # the installer creates the state file with (0, ""), a normal pair (auditor-3 07:45:33Z)
    args = dict(trusted_keys=keys, own_node_id="stage-a", own_role=ROLE, own_runtime_set_digest=RS, now=NOW,
                newest_accepted=(0, ""))
    args.update(kw)
    return S.decide(env, **args)


def test_c1_forged_signature_gives_bad_signature():
    k, keys = _keys()
    env = json.loads(_env(k, _body()))
    env["sig"] = base64.b64encode(b"x" * 64).decode()
    assert _d(json.dumps(env).encode(), keys)["reason"] == "bad_signature"


def test_c2_other_key_and_untrusted_and_rt_kids_are_refused():
    k, keys = _keys()
    other, _ = _keys()
    assert _d(_env(other, _body()), keys)["reason"] == "bad_signature"
    assert _d(_env(k, _body(), kid="kid-outside"), keys)["reason"] == "untrusted_kid"
    assert _d(_env(k, _body(), kid="rt-ticket"), keys)["reason"] == "untrusted_kid"


def test_c3_another_nodes_plan_is_not_this_node():
    k, keys = _keys()
    b = _body(coord="coord", members=[{"node_id": "coord", "overlay_ip": "10.44.0.10"},
                                      {"node_id": "other", "overlay_ip": "10.44.0.12"}])
    assert _d(_env(k, b), keys)["reason"] == "not_this_node"


def test_c4_expired_no_tolerance_and_not_yet_valid_gone():
    k, keys = _keys()
    assert _d(_env(k, _body(expires_at=int(NOW))), keys)["reason"] == "expired"
    assert _d(_env(k, _body(expires_at=int(NOW) - 1)), keys)["reason"] == "expired"


def test_c5_allow_is_the_coordinator_only():
    k, keys = _keys()
    d = _d(_env(k, _body()), keys)
    assert d["verdict"] == "serve" and d["allow"] == ["10.44.0.10"]
    assert "10.44.0.12" not in d["allow"]


def test_c6_ends_at_equals_expires_at():
    k, keys = _keys()
    b = _body(expires_at=int(NOW) + 3600)
    assert _d(_env(k, b), keys)["ends_at"] == int(NOW) + 3600


def test_c7_no_restart_after_expiry():
    k, keys = _keys()
    b = _body(expires_at=int(NOW) + 3600)
    assert _d(_env(k, b), keys)["verdict"] == "serve"
    assert _d(_env(k, b), keys, now=NOW + 3601)["reason"] == "expired"


def test_c8_bind_is_own_overlay_32_only():
    k, keys = _keys()
    assert _d(_env(k, _body(me_ip="10.44.0.11")), keys)["bind_address"] == "10.44.0.11"


def test_c9_revoked_plan_is_refused_even_when_valid():
    k, keys = _keys()
    assert _d(_env(k, _body(plan_id="p9")), keys, revoked_ids=["p9"])["reason"] == "revoked"


def test_c10_coordinator_missing():
    k, keys = _keys()
    b = _body(members=[{"node_id": "stage-a", "overlay_ip": "10.44.0.11"}])
    assert _d(_env(k, b), keys)["reason"] == "coordinator_missing"


def test_c11_members_digest_not_in_the_closed_schema():
    # the closed schema carries no members digest, so rule 7 has nothing to check: recorded, not silently passed
    assert "members_digest" not in V.BODY_KEYS


def test_c12_one_second_past_expiry_is_expired():
    k, keys = _keys()
    b = _body(expires_at=int(NOW) + 3600)
    assert _d(_env(k, b), keys, now=NOW + 3601)["reason"] == "expired"


@pytest.mark.parametrize("bad", ["0.0.0.0/0", "10.44.0.0", "192.168.1.5", "10.44.0.10/31", "10.44.0.255"])
def test_c13_bad_address_for_coordinator_or_bind(bad):
    k, keys = _keys()
    assert _d(_env(k, _body(coord_ip=bad)), keys)["reason"] == "bad_address"
    assert _d(_env(k, _body(me_ip=bad)), keys)["reason"] == "bad_address"


def test_c14_runtime_set_mismatch():
    k, keys = _keys()
    assert _d(_env(k, _body(runtime_set="other-set")), keys)["reason"] == "runtime_set_mismatch"


def test_c15_signature_is_checked_before_expiry():
    k, keys = _keys()
    bad = json.loads(_env(k, _body(expires_at=int(NOW) - 10)))
    bad["sig"] = base64.b64encode(b"y" * 64).decode()
    assert _d(json.dumps(bad).encode(), keys)["reason"] == "bad_signature"


def test_c16_role_not_stage_for_a_coordinator_named_node():
    k, keys = _keys()
    assert _d(_env(k, _body(coord="stage-a", members=[{"node_id": "stage-a", "overlay_ip": "10.44.0.10"},
                                                     {"node_id": "x", "overlay_ip": "10.44.0.11"}])),
              keys, own_role="coordinator")["reason"] == "role_not_stage"


def test_c17_lifetime_cap_on_remaining_life_with_boundary():
    k, keys = _keys()
    ok = _d(_env(k, _body(expires_at=int(NOW) + 6 * 3600 + 29)), keys)
    assert ok["verdict"] == "serve"
    assert _d(_env(k, _body(expires_at=int(NOW) + 6 * 3600 + 31)), keys)["reason"] == "lifetime_too_long"


def test_c18a_older_plan_is_superseded():
    k, keys = _keys()
    d = _d(_env(k, _body(expires_at=int(NOW) + 100, plan_id="p-old")), keys, newest_accepted=(int(NOW) + 200, "p-new"))
    assert d["reason"] == "superseded"


def test_c18b_equal_expiry_other_id_is_superseded_c18c_same_id_serves():
    k, keys = _keys()
    e = int(NOW) + 300
    assert _d(_env(k, _body(expires_at=e, plan_id="p-b")), keys,
              newest_accepted=(e, "p-a"))["reason"] == "superseded"
    assert _d(_env(k, _body(expires_at=e, plan_id="p-a")), keys,
              newest_accepted=(e, "p-a"))["verdict"] == "serve"


def test_c18d_restart_reads_the_pair_back_and_still_refuses_older():
    k, keys = _keys()
    newest = (int(NOW) + 300, "p-a")
    assert _d(_env(k, _body(expires_at=int(NOW) + 100, plan_id="p-z")), keys,
              newest_accepted=newest)["reason"] == "superseded"


def test_c18e_other_nodes_later_plan_does_not_move_the_mark():
    k, keys = _keys()
    other = _body(expires_at=int(NOW) + 9000, plan_id="p-other",
                  members=[{"node_id": "coord", "overlay_ip": "10.44.0.10"}, {"node_id": "x", "overlay_ip": "10.44.0.12"}])
    assert _d(_env(k, other), keys)["reason"] == "not_this_node"
    mine = _body(expires_at=int(NOW) + 3600, plan_id="p-mine")
    assert _d(_env(k, mine), keys, newest_accepted=(int(NOW) + 100, "p-old"))["verdict"] == "serve"


def test_c18f_missing_state_old_plan_is_unreadable_fresh_plan_serves():
    k, keys = _keys()
    assert _d(_env(k, _body(expires_at=int(NOW) + 1000)), keys, newest_accepted=None)["reason"] == "state_unreadable"
    fresh = _d(_env(k, _body(expires_at=int(NOW) + 6 * 3600 - 60)), keys, newest_accepted=None)
    assert fresh["verdict"] == "serve" and fresh["new_mark"] == (int(NOW) + 6 * 3600 - 60, "p1")


def test_c18g_serve_returns_the_pair_and_writes_nothing():
    k, keys = _keys()
    d = _d(_env(k, _body(expires_at=int(NOW) + 3600, plan_id="p-g")), keys, newest_accepted=(int(NOW) + 1, "p-old"))
    assert d["new_mark"] == (int(NOW) + 3600, "p-g")
    refused = _d(_env(k, _body(expires_at=int(NOW) + 7200, plan_id="p-h"), kid="rt-x"), keys,
                 newest_accepted=(int(NOW) + 1, "p-old"))
    assert refused["new_mark"] is None


def test_c19_parity_for_signature_cases_with_the_coordinator_verifier():
    k, keys = _keys()
    other, _ = _keys()
    for env in (_env(other, _body()), _env(k, _body(), kid="rt-x")):
        with pytest.raises(V.PlanRejected):
            V._verify_sig(json.loads(env)["plan"], json.loads(env)["sig"], json.loads(env)["kid"], keys)
        assert _d(env, keys)["verdict"] == "refuse"


GOLDEN = __import__("pathlib").Path(__file__).with_name("fixtures") / "split_serve_golden.json"


def _golden_body():
    return json.loads(GOLDEN.read_text(encoding="utf-8"))


def test_unstubbed_golden_backend_plan_is_served_with_the_real_validator():
    # a body the backend's split_signing.build_body builds (the same path that issues stage plans), run unstubbed
    k, keys = _keys()
    b = _golden_body()
    d = S.decide(_env(k, b), trusted_keys=keys, own_node_id="stage-a", own_role=ROLE,
                 own_runtime_set_digest="ab" * 32, now=1800000000.0, newest_accepted=(0, ""))
    assert d["verdict"] == "serve", d
    assert d["allow"] == ["10.44.0.10"] and d["bind_address"] == "10.44.0.11"
    assert d["new_mark"] == (1800003600, "sp-golden-1")


def test_unstubbed_one_byte_change_gives_bad_signature():
    k, keys = _keys()
    env = json.loads(_env(k, _golden_body()))
    env["plan"]["plan_id"] = "sp-golden-2"
    d = S.decide(json.dumps(env).encode(), trusted_keys=keys, own_node_id="stage-a", own_role=ROLE,
                 own_runtime_set_digest="ab" * 32, now=1800000000.0, newest_accepted=(0, ""))
    assert d["reason"] == "bad_signature"


def test_strict_parse_refuses_duplicate_keys_and_non_finite_numbers():
    k, keys = _keys()
    good = _env(k, _golden_body())
    dup = good.replace(b'"plan":', b'"plan":{"x":1},"plan":', 1)
    assert _d(dup, keys)["reason"] == "bad_envelope"
    nan = good.replace(b'"n_layer": 4', b'"n_layer": NaN', 1)
    assert _d(nan, keys)["reason"] == "bad_envelope"


def test_c19_parity_with_verify_plan_on_the_golden_corpus():
    # the same corpus through verify_plan and the stage verifier: every case refused by both (parity)
    k, keys = _keys()
    other, _ = _keys()
    cases = {
        "forged": _env(other, _golden_body()),
        "wrong_kid_rt": _env(k, _golden_body(), kid="rt-x"),
    }
    for name, env in cases.items():
        with pytest.raises(V.PlanRejected):
            V.verify_plan(json.loads(env), "stage-a", now=1800000000.0, trusted=keys)
        assert _d(env, keys)["verdict"] == "refuse", name
    # expired (c19): a correctly signed plan past expires_at is refused by both
    k3, keys3 = _keys()
    env_exp = _env(k3, _golden_body())
    with pytest.raises(V.PlanRejected):
        V.verify_plan(json.loads(env_exp), "stage-a", now=1800003601, trusted=keys3)
    assert S.decide(env_exp, trusted_keys=keys3, own_node_id="stage-a", own_role=ROLE,
                    own_runtime_set_digest="ab" * 32, now=1800003601, newest_accepted=(0, ""))["reason"] == "expired"
    # another node's plan: verify_plan refuses it as not for this node; the stage verifier refuses it too
    other_node = _golden_body()
    k2, keys2 = _keys()
    env_other = _env(k2, other_node)
    with pytest.raises(V.PlanRejected):
        V.verify_plan(json.loads(env_other), "not-a-member", now=1800000000.0, trusted=keys2)
    assert S.decide(env_other, trusted_keys=keys2, own_node_id="not-a-member", own_role=ROLE,
                    own_runtime_set_digest="ab" * 32, now=1800000000.0, newest_accepted=(0, ""))["verdict"] == "refuse"
