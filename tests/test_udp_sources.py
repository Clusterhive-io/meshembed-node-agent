"""udp_sources for the WireGuard listen port (developer3, 2026-12-17; rule of auditor-3 07:35:22Z, auditor MAIN 07:34:12Z).

A listener's allowed sources are its members' hosts when EVERY peer has an endpoint; with any dial-in peer the rate-limited
any-source accept stays, with the named reason dial_in_peer; a listener with no peer is refused; a listener's EMPTY list is
refused by the firewall itself (never an empty set that means 'any').
"""
import pytest

from meshembed_node import split_overlay_node as O

pytestmark = pytest.mark.unit

ME = "me"


def _body(*members):
    return {"members": [{"node_id": ME, "overlay_ip": "10.44.0.2", "endpoint": "192.0.2.1:51820", "wg_pubkey": "A" * 43 + "="}]
            + list(members)}


def _peer(node, ip, endpoint):
    return {"node_id": node, "overlay_ip": ip, "endpoint": endpoint, "wg_pubkey": "B" * 43 + "="}


def test_not_a_listener_writes_no_listen_source_and_no_reason():
    assert O.udp_source_plan(_body(_peer("p", "10.44.0.3", None)), ME, listener=False) == ([], None)


def test_all_peers_with_an_endpoint_give_their_hosts_only():
    body = _body(_peer("p1", "10.44.0.3", "198.51.100.7:51820"), _peer("p2", "10.44.0.4", "203.0.113.9:51820"))
    assert O.udp_source_plan(body, ME, listener=True) == (["198.51.100.7", "203.0.113.9"], None)


def test_all_dial_in_peers_keep_any_source_with_the_named_reason():
    body = _body(_peer("p1", "10.44.0.3", None), _peer("p2", "10.44.0.4", None))
    assert O.udp_source_plan(body, ME, listener=True) == (None, "dial_in_peer")


def test_a_mixed_listener_keeps_any_source_with_the_reason():
    body = _body(_peer("p1", "10.44.0.3", "198.51.100.7:51820"), _peer("p2", "10.44.0.4", None))
    assert O.udp_source_plan(body, ME, listener=True) == (None, "dial_in_peer")


def test_a_listener_with_no_peer_is_refused():
    with pytest.raises(O.Refused, match="udp_sources_empty"):
        O.udp_source_plan(_body(), ME, listener=True)


def test_the_firewall_refuses_a_listener_with_an_empty_list():
    with pytest.raises(O.Refused, match="udp_sources_empty"):
        O.firewall(["10.44.0.3"], listener=True, udp_sources=[], runner=lambda *a, **k: None)


def test_the_firewall_admits_only_the_listed_hosts_on_the_listen_port():
    text = O.firewall(["10.44.0.3"], listener=True, udp_sources=["198.51.100.7"], runner=lambda *a, **k: None)
    assert "ip saddr { 198.51.100.7 }" in text
    assert "udp dport 51820 drop" in text


def test_the_firewall_with_the_dial_in_reason_is_the_any_source_accept_as_before():
    text = O.firewall(["10.44.0.3"], listener=True, udp_sources=None, runner=lambda *a, **k: None)
    assert "udp dport 51820 ip saddr" not in text      # the RPC accept keeps its own saddr; the listen port has none
    assert "udp dport 51820 @th,64,8 1 limit rate" in text


def test_firewall_has_no_silent_any_source_default():
    import inspect
    p = inspect.signature(O.firewall).parameters["udp_sources"]
    assert p.default is inspect.Parameter.empty
    with pytest.raises(TypeError):
        O.firewall(["10.44.0.3"], listener=True, runner=lambda *a, **k: None)


def test_the_source_check_is_before_any_host_change_and_configure_is_not_called_on_refusal(tmp_path):
    from meshembed_node import split_launch as L

    class Spy:
        configured = 0

        def configure(self, *a, **k):
            Spy.configured += 1
            raise AssertionError("configure must not run for a refused plan")

    body = {"members": [{"node_id": ME, "overlay_ip": "10.44.0.2", "endpoint": "192.0.2.1:51820", "wg_pubkey": "A" * 43 + "="}]}
    with pytest.raises(L.Refused, match="udp_sources_empty"):      # a listener with no peer: refused by the launcher itself
        L.build_overlay(body, ME, "A" * 43 + "=", Spy(), tmp_path)
    assert Spy.configured == 0


def test_listener_of_follows_the_own_member_endpoint():
    assert O.listener_of(_body(_peer("p", "10.44.0.3", None)), ME) is True
    assert O.listener_of({"members": [{"node_id": ME, "overlay_ip": "10.44.0.2", "endpoint": None}]}, ME) is False


def test_the_dial_in_word_reaches_the_daemon_report_and_nothing_else_does():
    from meshembed_node import split_handoff as H
    base = {"state": "up", "peers": 2, "peers_seen": 1, "expires_at": 1000}
    assert H.overlay_state(base) == base                                   # no key added when absent (pins unchanged)
    assert H.overlay_state(dict(base, udp="dial_in_peer"))["udp"] == "dial_in_peer"
    assert "udp" not in H.overlay_state(dict(base, udp="10.1.2.3"))          # an address is never reported
    assert "udp" not in H.overlay_state(dict(base, udp="anything"))


def test_a_hostname_endpoint_is_refused_as_bad_endpoint():
    body = _body(_peer("p1", "10.44.0.3", "peer.example.org:51820"))
    with pytest.raises(O.Refused, match="bad_endpoint"):
        O.udp_source_plan(body, ME, listener=True)


def test_an_ipv6_literal_endpoint_is_refused_as_bad_endpoint():
    body = _body(_peer("p1", "10.44.0.3", "[2001:db8::7]:51820"))
    with pytest.raises(O.Refused, match="bad_endpoint"):
        O.udp_source_plan(body, ME, listener=True)


def _configure_listens(body, tmp_path):
    """configure()'s own decision (the listen-port argument it builds), with a fake runner: nothing runs on the host."""
    import base64, os
    key = base64.b64encode(b"\x01" * 32)
    priv = tmp_path / "private.key"
    priv.write_bytes(key)
    os.chmod(priv, 0o600)
    seen = []

    def runner(argv, stdin=None):
        seen.append(list(argv))
        return b""
    cfg = O.configure(body, ME, "A" * 43 + "=", wg_dir=tmp_path, runner=runner, owner_uid=os.getuid())
    return cfg["listener"], any("listen-port" in a for a in seen)


@pytest.mark.parametrize("own_ep,peer_ep", [
    ("192.0.2.1:51820", "198.51.100.7:51820"),   # listener, all peers with endpoints
    ("192.0.2.1:51820", None),                    # listener, a dial-in peer
    (None, "198.51.100.7:51820"),                 # not a listener
    (None, None),
])
def test_listener_of_agrees_with_configures_own_rule(tmp_path, own_ep, peer_ep):
    body = {"members": [
        {"node_id": ME, "overlay_ip": "10.44.0.2", "endpoint": own_ep, "wg_pubkey": "A" * 43 + "="},
        {"node_id": "p", "overlay_ip": "10.44.0.3", "endpoint": peer_ep, "wg_pubkey": "B" * 43 + "="},
    ]}
    cfg_listener, listens = _configure_listens(body, tmp_path)
    assert cfg_listener == listens == O.listener_of(body, ME)


def test_listener_of_is_false_without_an_own_member():
    assert O.listener_of({"members": [{"node_id": "p", "overlay_ip": "10.44.0.3", "endpoint": "198.51.100.7:51820"}]}, ME) is False
