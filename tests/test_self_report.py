"""C.1 self-report fields. The node's own path is read (read_self_report("Linux")); only the edge functions are replaced."""
import threading
import time
from types import SimpleNamespace as NS

import psutil
import pytest

from meshembed_node import self_report as SR

pytestmark = pytest.mark.unit

CPU_YES = "processor : 0\nflags : fpu avx avx2 fma f16c bmi2 sse4_2\n"
CPU_NO_BMI2 = "processor : 0\nflags : fpu avx avx2 fma f16c sse4_2\n"
KNOWN_KEYS = {"swappiness", "cpu_flags_kit", "libc_version", "link_speed_mbps", "link_speed_source"}


def _addrs(**ifaces):
    return {name: [NS(address=a)] for name, a in ifaces.items()}


def _edge(monkeypatch, files=None, toward=None, addrs=None, virtual=False, speed="1000", glibc="2.36"):
    """Replace only the edge: file reads, the route question, psutil's two calls, the virtual check, the glibc call."""
    files = files or {}
    monkeypatch.setattr(SR, "_read", lambda path: files.get(path))
    monkeypatch.setattr(SR, "our_address_toward", lambda peer: toward)
    monkeypatch.setattr(SR, "_is_virtual", lambda iface: virtual)
    monkeypatch.setattr(SR, "_speed_of", lambda iface: speed)
    monkeypatch.setattr(SR, "_glibc", lambda: glibc)
    monkeypatch.setattr(psutil, "net_if_addrs", lambda: addrs or {})


def test_swap_setting_counts_only_0_to_200():
    assert SR.swap_fields("60\n") == {"swappiness": 60}
    assert SR.swap_fields("0") == {"swappiness": 0}
    assert SR.swap_fields("250") == {}           # negative control: out of range
    assert SR.swap_fields("garbage") == {}


def test_kit_cpu_flags_and_libc():
    out = SR.cpu_fields(CPU_YES, "2.36")
    assert out["cpu_flags_kit"] == {"avx2": True, "fma": True, "f16c": True, "bmi2": True}
    assert out["libc_version"] == "2.36"


def test_negative_control_missing_bmi2_is_false():
    assert SR.cpu_fields(CPU_NO_BMI2, None)["cpu_flags_kit"]["bmi2"] is False


def test_link_speed_of_the_route_the_system_chose(monkeypatch):
    _edge(monkeypatch, files={SR.CPUINFO_PATH: CPU_YES}, toward="10.20.1.9",
          addrs=_addrs(cable="10.20.1.9", wifi="192.168.1.7"), speed="1000")
    out = SR.read_self_report("Linux", peer="10.20.1.5")
    assert out["link_speed_mbps"] == 1000 and out["link_speed_source"] == "peer_route"
    assert "cable" not in repr(out) and "10.20.1.9" not in repr(out)


def test_no_peer_is_marked_default_route(monkeypatch):
    _edge(monkeypatch, toward="192.168.1.7", addrs=_addrs(wifi="192.168.1.7"), speed="54")
    out = SR.read_self_report("Linux")
    assert out["link_speed_source"] == "default_route" and out["link_speed_mbps"] == 54


def test_negative_control_unknown_speed_minus_one_or_zero_is_absent(monkeypatch):
    for val in ("-1", "0", None):
        _edge(monkeypatch, toward="10.20.1.9", addrs=_addrs(cable="10.20.1.9"), speed=val)
        assert "link_speed_mbps" not in SR.read_self_report("Linux", peer="10.20.1.5")


def test_virtual_interface_is_absent_not_its_number(monkeypatch):
    _edge(monkeypatch, toward="10.20.1.9", addrs=_addrs(tun="10.20.1.9"), speed="10000", virtual=True)
    assert "link_speed_mbps" not in SR.read_self_report("Linux", peer="10.20.1.5")


def test_is_virtual_reads_the_device_link(tmp_path, monkeypatch):
    # the real check: a physical NIC has a device link under its sysfs entry; a bridge or tunnel does not
    net = tmp_path / "eth0"
    net.mkdir()
    (net / "device").mkdir()
    (tmp_path / "br0").mkdir()
    real = SR.os.path.exists
    monkeypatch.setattr(SR.os.path, "exists", lambda p: real(p.replace("/sys/class/net", str(tmp_path))))
    assert SR._is_virtual("eth0") is False
    assert SR._is_virtual("br0") is True


def test_no_interface_owns_the_address_is_absent(monkeypatch):
    _edge(monkeypatch, toward="10.99.0.5", addrs=_addrs(cable="10.20.1.9"), speed="1000")
    assert "link_speed_mbps" not in SR.read_self_report("Linux", peer="10.99.0.1")


def test_interface_name_and_addresses_never_in_the_output(monkeypatch):
    _edge(monkeypatch, files={SR.SWAPPINESS_PATH: "60", SR.CPUINFO_PATH: CPU_YES}, toward="10.20.1.9",
          addrs=_addrs(cable="10.20.1.9"), speed="1000")
    text = repr(SR.read_self_report("Linux", peer="10.20.1.5"))
    assert "cable" not in text and "10.20.1.9" not in text


def test_non_linux_reports_nothing():
    assert SR.read_self_report("Windows") == {}
    assert SR.read_self_report("Darwin") == {}


def test_our_address_toward_sends_nothing_and_fails_quietly():
    # a UDP connect sends nothing; with no route it returns None rather than raising
    got = SR.our_address_toward("0.0.0.0")
    assert got is None or isinstance(got, str)


def test_a_failing_group_is_absent_and_the_others_report(monkeypatch):
    _edge(monkeypatch, files={SR.SWAPPINESS_PATH: "x", SR.CPUINFO_PATH: CPU_YES}, toward="192.168.1.7",
          addrs=_addrs(wifi="192.168.1.7"), speed="54", glibc="2.36")

    def boom(iface):
        raise RuntimeError("boom")
    monkeypatch.setattr(SR, "_speed_of", boom)
    out = SR.read_self_report("Linux")
    assert "swappiness" not in out and "link_speed_mbps" not in out
    assert out["libc_version"] == "2.36" and out["cpu_flags_kit"]["avx2"] is True


def test_real_path_on_this_machine_has_only_the_known_shape():
    # the node's own call, no fakes: whatever this machine knows, the keys and types are the known ones
    out = SR.read_self_report("Linux")
    assert set(out) <= KNOWN_KEYS
    if "swappiness" in out:
        assert isinstance(out["swappiness"], int) and 0 <= out["swappiness"] <= 200
    if "link_speed_mbps" in out:
        assert isinstance(out["link_speed_mbps"], int) and out["link_speed_mbps"] > 0
        assert out["link_speed_source"] in ("peer_route", "default_route")
    if "cpu_flags_kit" in out:
        assert set(out["cpu_flags_kit"]) == set(SR.KIT_CPU_FLAGS)


def test_cache_returns_at_once_with_a_sleeping_reader():
    gate = threading.Event()

    def slow(platform):
        gate.wait(5)
        return {"swappiness": 60}
    t0 = time.monotonic()
    cache = SR.SelfReportCache("Linux", reader=slow, clock=lambda: 0.0)
    assert cache.get() == {}                     # no value yet, and it did not wait
    assert time.monotonic() - t0 < 1.0
    gate.set()
    for _ in range(200):
        if cache.reads:
            break
        time.sleep(0.01)
    assert cache.get() == {"swappiness": 60}


def test_cache_one_read_at_a_time_and_at_most_once_per_ttl():
    gate = threading.Event()
    calls = []

    def slow(platform):
        calls.append(1)
        gate.wait(5)
        return {}
    t = [0.0]
    cache = SR.SelfReportCache("Linux", reader=slow, clock=lambda: t[0])
    cache.get(); cache.get()
    assert len(calls) == 1                       # the second call starts no second read while the first runs
    gate.set()
    for _ in range(200):
        if cache.reads:
            break
        time.sleep(0.01)
    t[0] = SR.SelfReportCache.TTL_SECONDS - 1
    cache.get()
    assert len(calls) == 1                       # inside the TTL: no read
    t[0] = SR.SelfReportCache.TTL_SECONDS
    cache.get()
    for _ in range(200):
        if len(calls) == 2:
            break
        time.sleep(0.01)
    assert len(calls) == 2


def test_cache_gives_the_lock_back_when_no_thread_can_start(monkeypatch):
    calls = []
    cache = SR.SelfReportCache("Linux", reader=lambda p: calls.append(1) or {"swappiness": 5}, clock=lambda: 0.0)

    def no_threads(*a, **k):
        raise RuntimeError("can't start new thread")
    monkeypatch.setattr(SR.threading, "Thread", no_threads)
    assert cache.get() == {}                     # no thread: returns at once, no read
    assert calls == []
    monkeypatch.undo()                           # threads are back: the next call can read
    cache.get()
    for _ in range(200):
        if cache.reads:
            break
        time.sleep(0.01)
    assert cache.get() == {"swappiness": 5}
