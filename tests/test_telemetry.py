"""P2 phase 2, node side (auditor T4 and K1-K5): the block builder sends four whole numbers from a machine that KNOWS it is a desktop, and can
never change or delay a heartbeat. Fixtures stand in for each OS's psutil shape; nothing here reads the real machine."""
from __future__ import annotations

import importlib.util
import json
import pathlib
import socket
from collections import namedtuple
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from meshembed_node import telemetry, worker

pytestmark = pytest.mark.unit

REPO = pathlib.Path(__file__).resolve().parents[2]
BACKEND = REPO / "backend" / "app" / "node_telemetry.py"


@pytest.fixture(autouse=True)
def _on(monkeypatch):
    monkeypatch.setenv("MESHEMBED_NODE_TELEMETRY", "1")
    telemetry.reset()
    monkeypatch.setattr(telemetry, "_local_address", lambda url: "10.0.0.5")


LinuxTimes = namedtuple("LinuxTimes", "user nice system idle iowait irq softirq steal guest guest_nice")
WinTimes = namedtuple("WinTimes", "user system idle interrupt dpc")
MacTimes = namedtuple("MacTimes", "user nice system idle")


def fake_psutil(times, total_mb=16384, avail_mb=8192, ifaces=None, speed=1000):
    seq = list(times)
    state = {"i": 0}

    def cpu_times():
        v = seq[min(state["i"], len(seq) - 1)]
        state["i"] += 1
        return v

    mb = 1024 * 1024
    ifaces = ifaces if ifaces is not None else {"eth0": [SimpleNamespace(address="10.0.0.5")]}
    return SimpleNamespace(
        cpu_times=cpu_times,
        virtual_memory=lambda: SimpleNamespace(total=total_mb * mb, available=avail_mb * mb),
        net_if_addrs=lambda: ifaces,
        net_if_stats=lambda: {n: SimpleNamespace(speed=speed) for n in ifaces},
    )


DESKTOP = (lambda: False, lambda: {"present": False})
LAPTOP = (lambda: True, lambda: {"present": True, "plugged": True})
UNKNOWN = (lambda: None, lambda: None)


def beat(ps, who=DESKTOP, gate=None, now=0.0):
    return telemetry.block(who[0], who[1], gate, "https://b.example", psutil_mod=ps, now=now)


def linux_seq():
    return [LinuxTimes(100, 0, 50, 800, 0, 0, 0, 0, 0, 0), LinuxTimes(130, 0, 60, 860, 0, 0, 0, 0, 5, 0)]


def test_a_desktop_sends_four_whole_numbers_on_the_second_beat():
    ps = fake_psutil(linux_seq())
    first = beat(ps)
    assert first is not None and "cpu_busy_pct" not in first            # no CPU window yet: omitted, never 0
    assert first["v"] == 1 and first["ram_used_mb"] == 8192 and first["link_mbps"] == 1000
    telemetry.note_rtt(0.041)
    second = beat(ps, now=10.0)
    # busy = user+system delta 40, idle delta 60 (guest is already inside user and is skipped): 40 / 100
    assert second == {"v": 1, "cpu_busy_pct": 40, "ram_used_mb": 8192, "link_mbps": 1000, "rtt_backend_ms": 41}
    for k, v in second.items():
        assert type(v) is int, k


def test_a_laptop_or_a_machine_that_cannot_tell_sends_nothing():
    ps = fake_psutil(linux_seq())
    assert beat(ps, LAPTOP) is None
    telemetry.reset()
    assert beat(ps, UNKNOWN) is None
    telemetry.reset()
    assert telemetry.is_desktop(False, {"present": False}, None) is True
    assert telemetry.is_desktop(None, {"present": False}, None) is False          # is_laptop unknown
    assert telemetry.is_desktop(False, None, None) is False                       # battery report missing
    assert telemetry.is_desktop(False, {"present": True}, None) is False
    assert telemetry.is_desktop(False, {"present": False}, "on_battery") is False
    assert telemetry.is_desktop(False, {"present": False}, "battery_low") is False


def test_the_battery_gate_turns_a_cached_desktop_off_at_once():
    ps = fake_psutil(linux_seq())
    assert beat(ps) is not None
    assert beat(ps, gate="on_battery", now=1.0) is None


def test_the_owner_switch_off_sends_no_block(monkeypatch):
    monkeypatch.setenv("MESHEMBED_NODE_TELEMETRY", "0")
    assert beat(fake_psutil(linux_seq())) is None


def test_each_os_shape_of_psutil_reads_and_a_zero_link_speed_is_not_measured():
    for times in ([WinTimes(100, 50, 800, 5, 5), WinTimes(130, 60, 860, 6, 6)],
                  [MacTimes(100, 0, 50, 800), MacTimes(130, 0, 60, 860)]):
        telemetry.reset()
        ps = fake_psutil(times, speed=0)                   # macOS and many virtual NICs report 0
        beat(ps)
        blk = beat(ps, now=10.0)
        assert blk is not None and blk["cpu_busy_pct"] in range(0, 101)
        assert "link_mbps" not in blk, "a speed of 0 is 'not measured', never sent as 0"


def test_the_block_validates_against_the_backend_validator():
    spec = importlib.util.spec_from_file_location("backend_node_telemetry", BACKEND)
    be = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(be)                                           # stdlib-only at import time
    assert tuple(be.FIELDS) == telemetry.FIELDS and dict(be.BOUNDS) == telemetry.BOUNDS and be.VERSION == telemetry.VERSION
    ps = fake_psutil(linux_seq())
    beat(ps)
    telemetry.note_rtt(0.03)
    blk = beat(ps, now=10.0)
    assert be.validate(blk) == {k: v for k, v in blk.items() if k != "v"}
    assert len(json.dumps(blk, separators=(",", ":"))) <= be.MAX_BLOCK_BYTES


def test_k2_nothing_identifying_the_block_is_closed_integers_only():
    ps = fake_psutil(linux_seq(), ifaces={"Ethernet 7 (secret-lan)": [SimpleNamespace(address="10.0.0.5")]})
    beat(ps)
    telemetry.note_rtt(0.02)
    blk = beat(ps, now=10.0)
    assert set(blk) <= {"v", *telemetry.FIELDS}
    flat = json.dumps(blk)
    for leak in ("secret", "Ethernet", "10.0.0.5", "b.example"):
        assert leak not in flat
    assert all(type(v) is int and not isinstance(v, bool) for v in blk.values())


def test_values_are_clamped_and_garbage_is_omitted():
    assert telemetry._whole(250.0, 100) == 100
    assert telemetry._whole(-5, 100) == 0
    for bad in (None, "5", True, float("nan"), float("inf"), [1]):
        assert telemetry._whole(bad, 100) is None
    telemetry.note_rtt(1000.0)
    assert telemetry._rtt_ms == telemetry.BOUNDS["rtt_backend_ms"]
    telemetry.note_rtt("garbage")
    telemetry.note_rtt(None)
    telemetry.note_rtt(float("nan"))


def test_a_failing_read_omits_that_field_and_a_missing_psutil_omits_the_block():
    ps = fake_psutil(linux_seq())
    ps.virtual_memory = MagicMock(side_effect=RuntimeError("boom"))
    ps.net_if_stats = MagicMock(side_effect=OSError("no"))
    blk = beat(ps)
    assert blk is None                                                   # the first beat has no CPU window and both other reads failed
    telemetry.reset()
    broken = SimpleNamespace(cpu_times=MagicMock(side_effect=RuntimeError("x")), virtual_memory=MagicMock(side_effect=RuntimeError("y")),
                             net_if_addrs=MagicMock(side_effect=RuntimeError("z")), net_if_stats=MagicMock(side_effect=RuntimeError("w")))
    assert beat(broken) is None
    telemetry.reset()
    assert telemetry.block(lambda: (_ for _ in ()).throw(RuntimeError("no sensors")), lambda: None, None, "http://b", psutil_mod=ps) is None


def test_link_speed_is_read_every_sixth_beat_and_sent_in_between():
    calls = {"n": 0}
    ps = fake_psutil([LinuxTimes(i * 10, 0, i * 5, i * 100, 0, 0, 0, 0, 0, 0) for i in range(20)])
    real = ps.net_if_stats

    def counting():
        calls["n"] += 1
        return real()
    ps.net_if_stats = counting
    sent = [beat(ps, now=float(i)) for i in range(13)]
    assert calls["n"] == 3                                                # beats 1, 7, 13
    assert all(b is not None and b["link_mbps"] == 1000 for b in sent)    # the last reading rides every beat (the backend replaces)


def test_the_local_address_never_does_a_name_lookup_or_sends_a_packet(monkeypatch):
    monkeypatch.undo()                                                    # the real function, not the fixture's stub
    looked_up = []
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: looked_up.append(a))
    monkeypatch.setattr(socket, "gethostbyname", lambda *a, **k: looked_up.append(a))
    telemetry._local_address("https://meshembed.clusterhive.io/api")
    assert looked_up == []
    connected = []

    class FakeSock:
        def __init__(self, fam, kind):
            assert kind == socket.SOCK_DGRAM, "UDP connect only: it picks a route and sends nothing"
        def settimeout(self, t): pass
        def connect(self, addr): connected.append(addr)
        def getsockname(self): return ("10.9.9.9", 1234)
        def send(self, *a): raise AssertionError("nothing is ever sent")
        def sendto(self, *a): raise AssertionError("nothing is ever sent")
        def close(self): pass
    monkeypatch.setattr(socket, "socket", FakeSock)
    assert telemetry._local_address("https://meshembed.clusterhive.io") == "10.9.9.9"
    assert connected[-1][0] == telemetry._ROUTE_PROBE[0]
    assert telemetry._local_address("http://192.168.30.188:18080") == "10.9.9.9"
    assert connected[-1][0] == "192.168.30.188"


# --- the heartbeat: the K1 property -----------------------------------------------------------------------------------------------------

def _cfg():
    cfg = MagicMock()
    cfg.backend_url, cfg.api_key, cfg.node_id = "http://b", "k", "node-hb"
    return cfg


def test_k1_the_payload_is_byte_identical_when_the_builder_raises(monkeypatch):
    worker._HELD.clear()
    monkeypatch.setenv("MESHEMBED_NODE_TELEMETRY", "0")
    plain = worker._heartbeat_payload(_cfg())
    monkeypatch.setenv("MESHEMBED_NODE_TELEMETRY", "1")
    monkeypatch.setattr(telemetry, "block", MagicMock(side_effect=RuntimeError("boom")))
    with_error = worker._heartbeat_payload(_cfg())
    assert json.dumps(with_error, sort_keys=True) == json.dumps(plain, sort_keys=True)
    assert "telemetry" not in with_error


def test_the_block_is_added_to_the_payload_without_touching_the_other_keys(monkeypatch):
    worker._HELD.clear()
    monkeypatch.setenv("MESHEMBED_NODE_TELEMETRY", "0")
    plain = worker._heartbeat_payload(_cfg())
    monkeypatch.setattr(telemetry, "block", lambda *a, **k: {"v": 1, "ram_used_mb": 5})
    got = worker._heartbeat_payload(_cfg())
    assert got.pop("telemetry") == {"v": 1, "ram_used_mb": 5}
    assert got == plain


def test_the_round_trip_is_noted_only_after_an_answered_heartbeat(monkeypatch):
    seen = []
    monkeypatch.setattr(telemetry, "note_rtt", lambda s: seen.append(s))
    monkeypatch.setattr(worker, "_post", lambda *a, **k: {"ok": True})
    assert worker._post_heartbeat(_cfg()) == {"ok": True}
    assert len(seen) == 1 and seen[0] >= 0
    seen.clear()

    def refused(*a, **k):
        raise RuntimeError("401")
    monkeypatch.setattr(worker, "_post", refused)
    with pytest.raises(RuntimeError):
        worker._post_heartbeat(_cfg())
    assert seen == []                                                     # a refused or unanswered beat leaves no round trip
    monkeypatch.setattr(worker, "_post", lambda *a, **k: {"ok": 1})
    monkeypatch.setattr(telemetry, "note_rtt", MagicMock(side_effect=RuntimeError("x")))
    assert worker._post_heartbeat(_cfg()) == {"ok": 1}                    # a failing note never changes the answer


def test_the_module_reads_without_a_shell_a_subprocess_or_a_new_dependency():
    import ast
    tree = ast.parse(pathlib.Path(telemetry.__file__).read_text())
    imported = set()
    attrs = set()
    keywords = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or "").split(".")[0])
        elif isinstance(node, ast.Attribute):
            attrs.add(node.attr)
        elif isinstance(node, ast.keyword):
            keywords.add(node.arg)
    assert not (imported & {"subprocess", "requests", "urllib3", "http", "shlex"}), imported
    assert not (attrs & {"system", "popen", "Popen", "run", "check_output", "gethostbyname", "getaddrinfo", "gethostbyaddr"}), attrs
    assert "shell" not in keywords
    assert imported - {"__future__", "ipaddress", "logging", "os", "socket", "time", "typing", "urllib", "psutil"} == set(), imported
    assert "psutil" in (REPO / "node-agent" / "requirements.txt").read_text()
