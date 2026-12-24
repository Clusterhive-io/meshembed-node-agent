"""WG-ALWAYS P2 (auditor GO 2026-12-09T07:41:48Z; WG-7, WG-8), node half: the STANDING overlay of a one-owner pool.
Kind "overlay" (probe-shaped body): the root launcher builds meshdi0 for it, starts NO unit, never tears it down on a lease,
persists the verified plan (root 0600) and rebuilds from it after a reboot / a vanished interface / the end of a split plan,
re-verifying it every time (signature, expiry, names this node, kind; a nonce skip only for that exact plan). Its firewall has
no accept for the ggml RPC port (WG-8). A live split plan is never displaced."""
from __future__ import annotations

import base64
import json
import os
import stat
import time

import pytest

from meshembed_node import split_launch as L
from meshembed_node import split_overlay_node as ON
from meshembed_node import split_plan_verify as V
from test_split_launch import GOLD, NOW, TRUST, WG, FakeOverlay, _env, _me, box  # noqa: F401  (box is a fixture)

pytestmark = pytest.mark.unit
WG2 = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="


def _overlay_env(members=(("me", "10.44.0.2"), ("peer", "10.44.0.3")), *, kind="overlay", lifetime=24 * 3600 - 60, nonce=None,
                 pid="sp-overlay00000000000000000a", endpoints=None, mutate=None):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    k = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(GOLD["seed_hex"]))
    body = {"v": 3, "type": "meshembed.split_plan", "kind": kind, "plan_id": pid, "job_id": None, "model_sha": None,
            "coordinator": None,
            "members": [{"node_id": n, "overlay_ip": ip, "wg_pubkey": WG if n == "me" else WG2, "layers": None,
                         "endpoint": (endpoints or {}).get(n)} for n, ip in members],
            "expires_at": int(NOW) + lifetime, "nonce": nonce or os.urandom(16).hex(),
            "n_layer": None, "ngl": None, "ts": None}
    if mutate:
        mutate(body)
    return {"plan": body, "sig": base64.b64encode(k.sign(V.canonical(body))).decode(), "kid": "v1"}


class Ov(FakeOverlay):
    """FakeOverlay with an interface that is up after configure and gone after teardown (or by hand: a reboot)."""

    def __init__(self):
        super().__init__()
        self.up = False
        self.fw = []

    def configure(self, body, me, pub):
        out = super().configure(body, me, pub)
        self.up = True
        return out

    def firewall(self, peers, *, listener, udp_sources, rpc=True):
        self.fw.append({"peers": tuple(peers), "listener": listener, "rpc": rpc})
        return super().firewall(peers, listener=listener, udp_sources=udp_sources, rpc=rpc)

    def teardown(self):
        self.up = False
        super().teardown()

    def present(self):
        return self.up


def _applied(box):
    return json.loads((box["state"] / "applied.json").read_text())


def _stored(box):
    return json.loads((box["state"] / L.OVERLAY_PLAN_FILE).read_text())


def _configures(ov):
    return ov.log.count("configured")


def test_an_overlay_plan_builds_meshdi0_without_any_unit_and_is_persisted_root_only(box):
    ov = Ov()
    env = _overlay_env()
    box["put"](env)
    assert box["run"](overlay=ov) == "overlay_up"
    assert ov.up and _configures(ov) == 1
    assert box["calls"] == [] and ov.log[0] == "ensure_key"                   # no systemctl at all: no unit started or stopped
    assert _applied(box) == {"plan_id": env["plan"]["plan_id"], "expires_at": env["plan"]["expires_at"], "kind": "overlay"}
    assert _stored(box) == env
    st = os.lstat(box["state"] / L.OVERLAY_PLAN_FILE)
    assert stat.S_IMODE(st.st_mode) == 0o600 and st.st_uid == os.getuid()
    assert ov.fw == [{"peers": ("10.44.0.3",), "listener": False, "rpc": False}]       # WG-8: the RPC port is not opened


def test_wg8_the_standing_firewall_has_no_accept_for_the_rpc_port_but_a_split_plan_does():
    cap = []
    run = lambda argv, stdin: cap.append((list(argv), stdin)) or b""
    standing = ON.firewall(["10.44.0.3"], listener=True, udp_sources=None, runner=run, rpc=False)
    assert f"tcp dport {ON.RPC_PORT} drop" in standing
    assert "accept" not in "".join(l for l in standing.splitlines() if f"tcp dport {ON.RPC_PORT}" in l)
    split = ON.firewall(["10.44.0.3"], listener=True, udp_sources=None, runner=run)
    assert f'iifname "{ON.IFACE}" tcp dport {ON.RPC_PORT} ip saddr {{ 10.44.0.3 }} accept' in split


def _direct(box, ov, *, now=NOW, keep=None):
    """box['run'] does not forward `keep`; the lease tests call the launcher pass themselves."""
    return L.run_once(box["req"], _me(), state=box["state"], node_id_file=box["nid"], trusted=TRUST, local_ips={"10.44.0.2"},
                      models_dir=box["tmp"] / "models", applier=lambda params, n: "x", ready=(True, "ok"), overlay=ov,
                      systemctl=lambda *a: box["calls"].append(a), now=now, keep=keep)


def test_no_lease_tears_a_standing_overlay_down_but_a_probe_plan_is_still_leased(box):
    ov, keep = Ov(), box["tmp"] / "split-keep"                                 # no lease file at all = stale
    box["put"](_overlay_env())
    assert _direct(box, ov, keep=keep) == "overlay_up"
    for later in (NOW + 400, NOW + 3600):                                      # far beyond LEASE_S
        assert _direct(box, ov, now=later, keep=keep) == "no_request"
    assert ov.up and "teardown" not in ov.log[1:]
    # negative control: the same situation for a PROBE plan tears it down on the lease
    ov2 = Ov()
    probe = _overlay_env(kind="probe", pid="sp-probe00000000000000000b", lifetime=3600)
    (box["state"] / "applied.json").unlink()
    L.drop_stored_overlay(box["state"])
    box["put"](probe)
    assert _direct(box, ov2, keep=keep) == "probe_overlay_up"
    assert _direct(box, ov2, now=NOW + 400, keep=keep) == "lease_expired_torn_down"


def test_expiry_tears_it_down_and_the_stored_plan_is_not_restored_after_it(box):
    ov = Ov()
    env = _overlay_env(lifetime=3600)
    box["put"](env)
    assert box["run"](overlay=ov) == "overlay_up"
    late = env["plan"]["expires_at"] + 1
    assert box["run"](overlay=ov, now=late) == "expired_torn_down"
    assert not ov.up and _configures(ov) == 1
    assert not (box["state"] / L.OVERLAY_PLAN_FILE).exists()                      # WG-7: the expired stored plan was DELETED in that pass, not applied
    assert box["run"](overlay=ov, now=late + 30) == "no_request" and not ov.up and _configures(ov) == 1


def test_a_reboot_rebuilds_meshdi0_from_the_stored_plan_without_the_daemon(box):
    ov = Ov()
    env = _overlay_env()
    box["put"](env)
    assert box["run"](overlay=ov) == "overlay_up"
    ov.up = False                                                               # reboot: the interface and nft table are gone
    out = box["run"](overlay=ov, now=NOW + 60)                                  # the 60 s boot pass: NO request file
    assert out == "overlay_restored" and ov.up and _configures(ov) == 2
    assert _applied(box) == {"plan_id": env["plan"]["plan_id"], "expires_at": env["plan"]["expires_at"], "kind": "overlay"}   # the TTL is NOT extended
    assert box["calls"] == [] and ov.fw[-1]["rpc"] is False
    assert box["run"](overlay=ov, now=NOW + 90) == "no_request" and _configures(ov) == 2    # healed: nothing more to do


def test_wg7_a_stored_plan_is_reverified_every_time_and_never_applied_when_wrong(box):
    cases = {
        "tampered": lambda e: e["plan"]["members"][1].update(overlay_ip="10.44.0.9"),      # signature no longer matches
        "wrong_kind": None,                                                                   # a valid signed PROBE plan
        "other_node": None,                                                                   # a valid overlay plan that does not name me
    }
    for name in cases:
        ov = Ov()
        env = {"tampered": _overlay_env(),
               "wrong_kind": _overlay_env(kind="probe", pid="sp-probe00000000000000000c"),
               "other_node": _overlay_env(members=(("x", "10.44.0.7"), ("peer", "10.44.0.3")), pid="sp-other0000000000000000000d")}[name]
        if cases[name]:
            cases[name](env)
        L.store_overlay(box["state"], env)
        (box["state"] / "applied.json").write_text("{}") if (box["state"] / "applied.json").exists() else None
        out = box["run"](overlay=ov, now=NOW + 10)
        assert out == "overlay_stored_dropped", (name, out)
        assert not ov.up and _configures(ov) == 0 and not (box["state"] / L.OVERLAY_PLAN_FILE).exists(), name


def test_a_stored_file_that_is_not_root_0600_regular_is_never_read(box):
    ov = Ov()
    L.store_overlay(box["state"], _overlay_env())
    p = box["state"] / L.OVERLAY_PLAN_FILE
    os.chmod(p, 0o644)                                                          # group/other readable: not trusted
    assert box["run"](overlay=ov, now=NOW + 10) == "no_request" and not ov.up
    os.chmod(p, 0o600)
    p.unlink()
    other = box["tmp"] / "elsewhere.json"
    other.write_text(json.dumps(_overlay_env()))
    os.chmod(other, 0o600)
    p.symlink_to(other)                                                         # a symlink is never followed
    assert box["run"](overlay=ov, now=NOW + 20) == "no_request" and not ov.up and _configures(ov) == 0


def test_wg7_the_nonce_skip_is_only_for_the_exact_stored_plan(box):
    store = V.NonceStore(box["state"] / "nonces.json")
    env = _overlay_env()
    box["state"].mkdir(exist_ok=True)
    store.remember(env["plan"]["nonce"], env["plan"]["expires_at"], NOW)           # consumed when it was first applied
    ex = L._ExactNonce(store, env["plan"]["nonce"])
    assert ex.seen(env["plan"]["nonce"], NOW) is False                              # the stored plan itself: allowed
    other = os.urandom(16).hex()
    store.remember(other, env["plan"]["expires_at"], NOW)
    assert ex.seen(other, NOW) is True                                               # any other replayed nonce: refused
    # and as a REQUEST (not a restore) the same plan is a replay
    ov = Ov()
    box["put"](env)
    assert box["run"](overlay=ov) == "refused:plan_replayed" and not ov.up


def test_a_live_split_plan_is_never_displaced_and_the_overlay_returns_when_it_ends(box):
    ov = Ov()
    box["put"](_env())                                                              # a primary split plan (members coord, me)
    assert box["run"](overlay=ov) == "stage_started"
    split_pid = _applied(box)["plan_id"]
    env = _overlay_env()
    box["put"](env)
    assert box["run"](overlay=ov) == "overlay_deferred"
    assert _applied(box)["plan_id"] == split_pid and _configures(ov) == 1            # the split plan keeps meshdi0
    assert _stored(box) == env                                                       # but the overlay is remembered
    rv = box["tmp"] / "split-revoke"
    rv.write_text(json.dumps({"plan_id": split_pid}))
    os.chmod(rv, 0o600)
    out = box["run"](overlay=ov, revoke=rv, now=NOW + 5)
    assert out == "overlay_restored", out                                            # the split plan ended: the standing tunnel is back
    assert _applied(box)["kind"] == "overlay" and ov.up and _configures(ov) == 2 and ov.fw[-1]["rpc"] is False


def test_a_revocation_of_the_overlay_plan_tears_down_and_forgets_it(box):
    ov = Ov()
    env = _overlay_env()
    box["put"](env)
    assert box["run"](overlay=ov) == "overlay_up"
    rv = box["tmp"] / "split-revoke"
    rv.write_text(json.dumps({"plan_id": "sp-someone-else"}))
    os.chmod(rv, 0o600)
    assert box["run"](overlay=ov, revoke=rv, now=NOW + 1) == "no_request" and ov.up      # not this plan: ignored
    assert (box["state"] / L.OVERLAY_PLAN_FILE).exists()
    rv.write_text(json.dumps({"plan_id": env["plan"]["plan_id"]}))
    os.chmod(rv, 0o600)
    assert box["run"](overlay=ov, revoke=rv, now=NOW + 2) == "revoked_torn_down"
    assert not ov.up and not (box["state"] / L.OVERLAY_PLAN_FILE).exists()                # a removed member keeps nothing
    assert box["run"](overlay=ov, now=NOW + 40) == "no_request" and not ov.up              # and nothing comes back


def test_a_revocation_of_the_stored_plan_while_a_split_plan_runs_deletes_the_stored_copy(box):
    ov = Ov()
    box["put"](_env())
    assert box["run"](overlay=ov) == "stage_started"
    env = _overlay_env()
    box["put"](env)
    assert box["run"](overlay=ov) == "overlay_deferred"
    rv = box["tmp"] / "split-revoke"
    rv.write_text(json.dumps({"plan_id": env["plan"]["plan_id"]}))
    os.chmod(rv, 0o600)
    assert box["run"](overlay=ov, revoke=rv, now=NOW + 3) == "no_request"
    assert not (box["state"] / L.OVERLAY_PLAN_FILE).exists()


def test_the_same_peers_re_issued_renew_the_plan_without_rebuilding_the_tunnel(box):
    ov = Ov()
    a = _overlay_env(pid="sp-overlay00000000000000000a")
    box["put"](a)
    assert box["run"](overlay=ov) == "overlay_up" and _configures(ov) == 1
    b = _overlay_env(pid="sp-overlay00000000000000000b", lifetime=24 * 3600 - 30)
    box["put"](b)
    assert box["run"](overlay=ov, now=NOW + 60) == "overlay_refreshed" and _configures(ov) == 1      # no blip
    assert _applied(box)["plan_id"] == "sp-overlay00000000000000000b" and _stored(box) == b
    c = _overlay_env(members=(("me", "10.44.0.2"), ("peer", "10.44.0.3"), ("third", "10.44.0.4")), pid="sp-overlay00000000000000000c")
    box["put"](c)
    assert box["run"](overlay=ov, now=NOW + 120) == "overlay_up" and _configures(ov) == 2           # a membership change rebuilds


def test_an_overlay_plan_for_another_key_is_refused_before_anything_is_configured(box):
    ov = Ov()
    ov.key = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM="
    box["put"](_overlay_env())
    assert box["run"](overlay=ov) == "refused:own_wg_key_mismatch"
    assert not ov.up and _configures(ov) == 0


def test_an_overlay_plan_never_reaches_derive_apply_or_a_unit(box):
    ov, hit = Ov(), []
    box["put"](_overlay_env())
    assert box["run"](overlay=ov, applier=lambda params, now: hit.append(params) or "x") == "overlay_up"
    assert hit == [] and box["calls"] == []


def test_the_overlay_kind_is_probe_shaped_in_the_verifier():
    ok = _overlay_env()["plan"]
    V.validate_body(ok)
    for edit in (lambda b: b.update(job_id="job-1"), lambda b: b.update(coordinator="me"), lambda b: b.update(model_sha="0" * 64),
                 lambda b: b["members"][0].update(layers=[0, 1]), lambda b: b.update(n_layer=3), lambda b: b.update(ts=[1])):
        bad = json.loads(json.dumps(ok))
        edit(bad)
        with pytest.raises(V.PlanRejected):
            V.validate_body(bad)
    store = V.NonceStore(__import__("pathlib").Path(__import__("tempfile").mkdtemp()) / "n.json")
    with pytest.raises(V.PlanRejected, match="plan_lifetime_too_long"):                   # the 24 h ceiling still applies
        V.verify_plan(_overlay_env(lifetime=V.MAX_LIFETIME_S + 3600), "me", nonces=store, trusted=TRUST)
    assert V.verify_plan(_overlay_env(lifetime=V.MAX_LIFETIME_S - 60), "me", nonces=store, trusted=TRUST)["kind"] == "overlay"


def test_p2_t1_after_a_split_plan_ends_the_standing_table_is_back_to_no_rpc_accept(box):
    """Auditor 09:29:25Z, P2-T1: the one path where WG-8 could quietly lapse. Overlay up (rpc closed) -> a split plan is applied over it
    (its table opens the RPC port, as it must) -> the split plan ends -> the standing plan is rebuilt and the table has NO 50052 accept."""
    ov = Ov()
    box["put"](_overlay_env())
    assert box["run"](overlay=ov) == "overlay_up"
    assert ov.fw[-1]["rpc"] is False
    box["put"](_env())                                                        # a split plan arrives and takes meshdi0
    assert box["run"](overlay=ov, now=NOW + 5) == "stage_started"
    assert ov.fw[-1]["rpc"] is True and _applied(box).get("kind") != "overlay"   # during the split the RPC accept exists; the record is a split, not the overlay
    split_pid = _applied(box)["plan_id"]
    rv = box["tmp"] / "split-revoke"
    rv.write_text(json.dumps({"plan_id": split_pid}))
    os.chmod(rv, 0o600)
    assert box["run"](overlay=ov, revoke=rv, now=NOW + 10) == "overlay_restored"
    assert [f["rpc"] for f in ov.fw] == [False, True, False]                  # the order of the tables: closed, open for the split, closed again
    assert _applied(box)["kind"] == "overlay" and ov.up
    # the same by EXPIRY of the split plan instead of a revocation
    ov2 = Ov()
    L.drop_stored_overlay(box["state"])
    (box["state"] / "applied.json").write_text("{}")
    env = _overlay_env(pid="sp-overlay00000000000000000x")
    box["put"](env)
    assert box["run"](overlay=ov2, now=NOW + 20) == "overlay_up"
    box["put"](_env(nonce="ee" * 16, lifetime=300))
    assert box["run"](overlay=ov2, now=NOW + 25) == "stage_started"
    exp = _applied(box)["expires_at"]
    assert box["run"](overlay=ov2, now=exp + 1) == "overlay_restored"
    assert [f["rpc"] for f in ov2.fw] == [False, True, False] and _applied(box)["kind"] == "overlay"


# ---- WG-ALWAYS P3 (WG-5): the state report -- a state word and counts, nothing else ---------------------------------------------

class OvS(Ov):
    def __init__(self, peers=2, seen=1):
        super().__init__()
        self.st = {"peers": peers, "seen": seen}

    def status(self):                                                        # like the real one: nothing counted without the interface
        return {"present": True, **self.st} if self.up else {"present": False, "peers": 0, "seen": 0}


def _ready(box):
    return json.loads((box["state"] / "ready.json").read_text())


def test_ready_json_reports_up_with_counts_and_the_plan_expiry_only(box):
    ov, env = OvS(peers=3, seen=2), _overlay_env()
    box["put"](env)
    assert box["run"](overlay=ov) == "overlay_up"
    assert _ready(box)["overlay"] == {"state": "up", "peers": 3, "peers_seen": 2, "expires_at": env["plan"]["expires_at"]}
    blob = json.dumps(_ready(box)["overlay"])
    for secret in (WG, WG2, "10.44.", "192.168.", "endpoint", "pubkey", "private"):
        assert secret not in blob                                             # WG-5: no key, endpoint or address


def test_ready_json_reports_down_when_the_standing_plan_exists_but_meshdi0_does_not(box):
    ov, env = OvS(), _overlay_env()
    box["put"](env)
    assert box["run"](overlay=ov) == "overlay_up"
    ov.up = False                                                            # reboot; the launcher is not ready yet (e.g. wg tools missing)
    box["run"](overlay=ov, ready=(False, "wireguard_unavailable"), now=NOW + 60)
    assert _ready(box)["overlay"] == {"state": "down", "peers": 0, "peers_seen": 0, "expires_at": env["plan"]["expires_at"]}
    box["run"](overlay=ov, now=NOW + 90)                                     # ready again: restored from the stored plan
    assert _ready(box)["overlay"]["state"] == "up"


def test_ready_json_reports_split_while_a_split_plan_holds_the_tunnel(box):
    ov = OvS()
    box["put"](_env())
    assert box["run"](overlay=ov) == "stage_started"
    box["put"](_overlay_env())
    assert box["run"](overlay=ov) == "overlay_deferred"
    assert _ready(box)["overlay"]["state"] == "split"


def test_no_standing_plan_means_no_overlay_key_in_ready_json(box):
    ov = OvS()
    box["put"](_env())
    assert box["run"](overlay=ov) == "stage_started"
    assert "overlay" not in _ready(box)


def test_status_counts_handshakes_and_never_returns_a_key(tmp_path):
    sysfs = tmp_path / "net"
    (sysfs / ON.IFACE).mkdir(parents=True)
    now = 1_800_000_000
    out = f"AAAA\t{now - 30}\nBBBB\t0\nCCCC\t{now - 5000}\nbad line\nDDDD\tnotanumber\n".encode()
    st = ON.status(runner=lambda argv, stdin: out if argv[:3] == ["wg", "show", ON.IFACE] else b"", sysfs=sysfs, now=now)
    assert st == {"present": True, "peers": 4, "seen": 1}
    assert ON.status(runner=lambda a, s: (_ for _ in ()).throw(RuntimeError("x")), sysfs=sysfs, now=now) == \
        {"present": True, "peers": 0, "seen": 0}
    assert ON.status(sysfs=tmp_path / "nowhere", now=now) == {"present": False, "peers": 0, "seen": 0}
