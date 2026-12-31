"""The Windows socket factory's pure parts (any machine): the address bytes, the length check, the flags.
The ctypes calls run on Windows only (the rows job)."""
import socket
import time

import pytest

from meshembed_node import win_socket_factory as F

pytestmark = pytest.mark.unit


def test_the_address_is_family_one_then_the_utf8_path_and_a_zero():
    b = F.sockaddr_un_bytes("serve.sock")
    assert b[:2] == (1).to_bytes(2, "little")
    assert b[2:2 + len("serve.sock")] == "serve.sock".encode("utf-8") and b[2 + len("serve.sock")] == 0
    assert len(b) == F.SOCKADDR_UN_MAX == 110 and b[2 + len("serve.sock") + 1:] == b"\x00" * (110 - 13)


def test_a_path_too_long_is_refused_before_any_call():
    with pytest.raises(ValueError):
        F.sockaddr_un_bytes("x" * 108)
    assert len(F.sockaddr_un_bytes("x" * 107)) == 110


def test_the_flags_are_overlapped_and_not_inheritable():
    assert F.WSA_FLAG_OVERLAPPED == 0x01
    assert F.WSA_FLAG_NO_HANDLE_INHERIT == 0x80
    assert F.AF_UNIX_WINDOWS == 1 and F.SOCK_STREAM == 1


def test_shutdown_wakes_a_reader_blocked_in_another_thread_within_a_slice():
    """The mark: a reader blocked in recv (in its slices) is answered 0 once shutdown is called, here on a Linux socket pair."""
    import threading
    import time
    a, b = socket.socketpair()
    ra = F.WakeableSocket(fileno=a.detach())
    result = {}

    def reader():
        result["got"] = ra.recv(65536)
    ra.settimeout(30)
    rt = threading.Thread(target=reader, daemon=True)
    rt.start()
    time.sleep(0.3)
    t0 = time.monotonic()
    ra.shutdown(socket.SHUT_RDWR)
    rt.join(2.0)
    assert not rt.is_alive(), "the reader is woken"
    assert result.get("got") == b"" and time.monotonic() - t0 < 1.0
    ra.close()
    b.close()


def test_the_time_limit_still_holds_for_a_silent_peer():
    import socket as S
    a, b = S.socketpair()
    ra = F.WakeableSocket(fileno=a.detach())
    ra.settimeout(0.6)
    t0 = time.monotonic()
    with pytest.raises(S.timeout):
        ra.recv(10)
    assert time.monotonic() - t0 < 2.0
    ra.close()
    b.close()


def test_data_comes_through_the_slices():
    import socket as S
    a, b = S.socketpair()
    ra = F.WakeableSocket(fileno=a.detach())
    ra.settimeout(5)
    b.sendall(b"hello")
    assert ra.recv(10) == b"hello"
    ra.close()
    b.close()
