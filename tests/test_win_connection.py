"""The connection to the socket file (win_connection.py): a whole answer, the time limit, shutdown waking a reader in
another thread, and the engine's end of an asker that has gone. Linux (AF_UNIX); the Windows rows are separate."""
import os
import socket
import tempfile
import threading
import time
from pathlib import Path

import pytest

from meshembed_node import win_connection as WC

pytestmark = pytest.mark.unit

pytestmark_linux = pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="AF_UNIX needed")


def _read_request(conn):
    """The whole request: the head up to the blank line, then the body of its Content-Length (one recv is not enough:
    http.client sends the head and the body as two pieces, auditor MAIN's reading of 21:39:16Z)."""
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = conn.recv(65536)
        if not chunk:
            return buf
        buf += chunk
    head, _, rest = buf.partition(b"\r\n\r\n")
    length = 0
    for line in head.split(b"\r\n"):
        if line.lower().startswith(b"content-length:"):
            length = int(line.split(b":", 1)[1])
    while len(rest) < length:
        chunk = conn.recv(65536)
        if not chunk:
            break
        rest += chunk
    return head + b"\r\n\r\n" + rest


def _server(path, handler):
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(1)

    def run():
        conn, _ = srv.accept()
        try:
            handler(conn)
        finally:
            conn.close()
            srv.close()

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t


@pytest.fixture
def sockpath():
    d = tempfile.mkdtemp(prefix="wc")
    p = os.path.join(d, "serve.sock")
    yield p
    try:
        os.unlink(p)
    except OSError:
        pass


def test_a_whole_answer_comes_through_the_connection(sockpath):
    def handler(conn):
        _read_request(conn)
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    t = _server(sockpath, handler)
    c = WC.SocketHTTPConnection(sockpath, timeout=5)
    c.request("POST", "/v1/chat/completions", body=b"{}")
    r = c.getresponse()
    assert r.status == 200 and r.read() == b"ok"
    c.close()
    t.join(2)


def test_the_time_limit_fires_when_no_answer_comes(sockpath):
    def handler(conn):
        _read_request(conn)
        time.sleep(3)                                  # never answers within the limit
    t = _server(sockpath, handler)
    c = WC.SocketHTTPConnection(sockpath, timeout=0.5)
    c.request("POST", "/v1/chat/completions", body=b"{}")
    started = time.monotonic()
    with pytest.raises(OSError):
        c.getresponse()
    assert time.monotonic() - started < 2.0, "the time limit fires within about its own length"
    c.close()
    t.join(4)


def test_a_connect_that_fails_raises_and_no_socket_is_left_open(sockpath):
    before = len(os.listdir("/proc/self/fd"))
    with pytest.raises(OSError):
        WC.SocketHTTPConnection(sockpath + ".missing", timeout=1).request("GET", "/")
    assert len(os.listdir("/proc/self/fd")) == before, "the failed socket is closed, not left open"


def test_without_af_unix_and_without_a_factory_the_connection_says_so_at_once(monkeypatch):
    monkeypatch.delattr(socket, "AF_UNIX", raising=False)
    with pytest.raises(RuntimeError):
        WC.SocketHTTPConnection("x.sock", timeout=1)


def _stream_case(sockpath, connection_close):
    """stream_job with our connection as its opener, a server that streams slowly, and a backend that refuses the frame:
    the attempt is dropped, and the engine must see the end of input within two seconds (auditor MAIN 21:40:37Z, 2).
    Kept case: chunked transfer, so http.client keeps the socket (auditor-3 21:49:15Z, 1). Close case: Connection: close."""
    from meshembed_node import serve_client as SC
    seen = {}
    conns = []

    def handler(conn):
        _read_request(conn)
        if connection_close:
            head = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n"
        else:
            head = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n"
        conn.sendall(head)
        conn.settimeout(0.05)
        deadline = time.monotonic() + 15
        piece = b'data: {"choices":[{"index":0,"delta":{"content":"a"}}]}\n\n'
        while time.monotonic() < deadline:
            try:
                if conn.recv(1) == b"":                # the asker's shutdown: end of input from the engine's side
                    seen["eof_at"] = time.monotonic()
                    return
            except socket.timeout:
                pass
            except OSError:
                seen["eof_at"] = time.monotonic()
                return
            try:
                out = piece if connection_close else (b"%x\r\n" % len(piece)) + piece + b"\r\n"
                conn.sendall(out)
            except OSError:
                seen["eof_at"] = time.monotonic()
                return
            time.sleep(0.2)

    t = _server(sockpath, handler)

    def post(path, payload, timeout):
        if conns:
            seen.setdefault("sock_at_first_frame", conns[0].sock is not None)
        return 200, {"accepted": False}                # the backend let the attempt go

    job = {"req_id": "r1", "body": {"model": "m", "messages": []}}

    def opener(timeout):
        c = WC.SocketHTTPConnection(sockpath, timeout)
        conns.append(c)
        return c

    ok, code = SC.stream_job(post, "n1", job, sock=None, opener=opener, timeout=10)
    returned = time.monotonic()
    t.join(20)
    assert (ok, code) == (False, "dropped"), (ok, code)
    assert "eof_at" in seen, "the engine saw the end of input"
    assert seen["eof_at"] - returned < 2.0, seen              # the agreed two seconds
    assert seen.get("sock_at_first_frame") is (not connection_close), (
        "the kept case has its socket; the Connection: close case has none once the head is read", seen)


def test_stream_job_dropped_then_the_engine_sees_the_end_in_pieces(sockpath):
    _stream_case(sockpath, connection_close=False)


def test_stream_job_dropped_with_connection_close_the_engine_sees_the_end(sockpath):
    _stream_case(sockpath, connection_close=True)
