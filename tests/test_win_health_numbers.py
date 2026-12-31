"""health (the bare probe) and take_number (the store on disk), pure: socket pairs stand for the server; run in memory."""
import os
import socket
import threading
import time

import pytest

from meshembed_node import win_launch_health as H
from meshembed_node import win_launcher as L
from meshembed_node.win_launch_plan import LaunchRefused

pytestmark = pytest.mark.unit


def _server_answering(status_line: bytes, delay: float = 0.0):
    """A server end that reads the request and answers, after delay seconds. Returns (client, thread)."""
    a, b = socket.socketpair()

    def serve():
        try:
            b.recv(4096)
            time.sleep(delay)
            b.sendall(status_line + b"Content-Length: 0\r\nConnection: close\r\n\r\n")
        except OSError:
            pass
        finally:
            b.close()
    t = threading.Thread(target=serve, daemon=True)
    t.start()
    return a, t


def _factory_of(sock):
    return lambda path, timeout: sock


def test_a_200_is_yes():
    client, t = _server_answering(b"HTTP/1.1 200 OK\r\n")
    assert H.probe("unused", _factory_of(client)) is True
    t.join(2)


@pytest.mark.parametrize("status", [b"HTTP/1.1 503 Service Unavailable\r\n", b"HTTP/1.1 404 Not Found\r\n"])
def test_anything_but_200_is_no(status):
    client, t = _server_answering(status)
    assert H.probe("unused", _factory_of(client)) is False
    t.join(2)


def test_no_socket_is_no_and_never_an_exception():
    def refused(path, timeout):
        raise ConnectionRefusedError("nobody there")
    assert H.probe("unused", refused) is False


def test_a_server_that_never_answers_is_no_within_about_two_seconds():
    a, b = socket.socketpair()                               # nobody answers on b
    started = time.monotonic()
    assert H.probe("unused", _factory_of(a)) is False
    assert time.monotonic() - started < 3.5
    b.close()


def test_the_connection_is_closed_on_a_no(tmp_path):
    client, t = _server_answering(b"HTTP/1.1 503 Service Unavailable\r\n")
    H.probe("unused", _factory_of(client))
    t.join(2)
    time.sleep(0.1)
    with pytest.raises(OSError):
        client.recv(1)                                       # closed: the socket is gone


def test_take_number_writes_the_nonce_and_a_second_take_is_a_replay(tmp_path):
    take = L.take_number_for(str(tmp_path))
    plan = {"nonce": "n-1", "expires_at": int(time.time()) + 600}
    take(plan, "serve")
    with pytest.raises(RuntimeError) as ex:
        take(plan, "serve")
    assert str(ex.value) == "plan_replayed"
    assert os.path.exists(os.path.join(str(tmp_path), "serve-plan-nonces.json"))


@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root writes into a 0500 folder: the test needs a user")
def test_a_number_that_cannot_be_written_is_not_taken(tmp_path):
    locked = tmp_path / "state"
    locked.mkdir()
    os.chmod(locked, 0o500)                                  # read and enter only: the write must fail
    try:
        take = L.take_number_for(str(locked))
        with pytest.raises(OSError):
            take({"nonce": "n-2", "expires_at": int(time.time()) + 600}, "serve")
        assert not os.path.exists(os.path.join(str(locked), "serve-plan-nonces.json"))
    finally:
        os.chmod(locked, 0o700)


def test_every_word_of_the_set_files_is_in_the_word_list(tmp_path):
    from meshembed_node import win_launch_manifest as M
    from meshembed_node import win_launch_words as WD
    data = b"x"
    import hashlib
    data = f"{'a' * 64}  ./llama-server.exe\n".encode()
    items = M.files_for_plan({"rt": str(tmp_path / "rt"), "m": str(tmp_path / "m")}, "c" * 64, data,
                             expected_sum=hashlib.sha256(data).hexdigest())
    for item in items:
        assert item[2] in WD.REFUSAL_WORDS and item[3] in WD.REFUSAL_WORDS, item


def test_a_server_that_drips_leaves_no_health_thread_behind():
    """auditor-3 02:12:17Z, 2: one byte a second of the head; at the 'no' the caller shuts the socket, the thread ends."""
    a, b = socket.socketpair()

    def drip():
        try:
            b.recv(4096)
            for byte in b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n":
                time.sleep(0.4)
                b.sendall(bytes([byte]))
        except OSError:
            pass
    threading.Thread(target=drip, daemon=True).start()
    assert H.probe("unused", _factory_of(a)) is False
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline and any(t.name == H.THREAD_NAME for t in threading.enumerate()):
        time.sleep(0.05)
    assert not any(t.name == H.THREAD_NAME for t in threading.enumerate())
    b.close()


def test_the_factory_is_required_so_leaving_it_out_is_an_error_not_a_no():
    import inspect
    with pytest.raises(TypeError):
        H.probe("unused")                                    # no factory: the call itself fails
    assert inspect.signature(H.probe).parameters["sock_factory"].default is inspect._empty


def test_a_real_server_on_a_socket_file_with_the_real_af_unix_factory_is_yes(tmp_path):
    """auditor-3 02:14:39Z: the real factory and a real socket file; the tests above hand in a finished pair."""
    from meshembed_node import win_connection as WC
    path = str(tmp_path / "health.sock")
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(1)

    def serve():
        conn, _ = srv.accept()
        try:
            conn.recv(4096)
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        finally:
            conn.close()
    t = threading.Thread(target=serve, daemon=True)
    t.start()
    try:
        assert H.probe(path, WC._af_unix) is True
    finally:
        t.join(2)
        srv.close()

