"""SETUP-PAGE-FOREIGN-SITE (auditor MAIN 23:46:13Z, G13 section 3; developer, 0.3.96): the setup page of a computer waiting for its
invite must not take an invite from a web page of another site. Real HTTP against the real handler, on a free port."""
import http.client
import json
import threading
import socketserver

import pytest

from meshembed_node import setup_server as S

pytestmark = pytest.mark.unit


@pytest.fixture
def server(monkeypatch):
    srv = socketserver.TCPServer(("127.0.0.1", 0), S._Handler)
    port = srv.server_address[1]
    monkeypatch.setattr(S, "SETUP_PORT", port)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield port
    srv.shutdown()
    srv.server_close()


def _req(port, method, path, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    hdrs = {"Host": f"127.0.0.1:{port}"}
    hdrs.update(headers or {})
    conn.request(method, path, body=body, headers=hdrs)
    r = conn.getresponse()
    data = r.read()
    conn.close()
    return r.status, data


GOOD_BODY = json.dumps({"invite_token": "ab" * 32}).encode()


def test_a_foreign_origin_is_refused(server):
    st, _ = _req(server, "POST", "/api/setup", GOOD_BODY, {
        "Content-Type": "application/json", "Origin": "https://evil.example", "X-Setup-Token": S.SETUP_TOKEN})
    assert st == 403


def test_a_foreign_host_is_refused_on_the_page_and_on_status(server):
    st, _ = _req(server, "GET", "/", None, {"Host": "evil.example"})
    assert st == 403
    st, _ = _req(server, "GET", "/api/status", None, {"Host": "evil.example"})
    assert st == 403


def test_a_text_plain_request_is_refused(server):
    st, _ = _req(server, "POST", "/api/setup", GOOD_BODY, {
        "Content-Type": "text/plain", "X-Setup-Token": S.SETUP_TOKEN})
    assert st == 415


def test_a_request_without_the_token_is_refused(server):
    st, _ = _req(server, "POST", "/api/setup", GOOD_BODY, {"Content-Type": "application/json"})
    assert st == 403


def test_a_wrong_token_is_refused(server):
    st, _ = _req(server, "POST", "/api/setup", GOOD_BODY, {
        "Content-Type": "application/json", "X-Setup-Token": "not-the-token"})
    assert st == 403


def test_the_page_still_works_and_carries_the_token(server):
    st, data = _req(server, "GET", "/")
    assert st == 200
    assert S.SETUP_TOKEN.encode() in data, "the page carries the token it sends back"
    assert b"__SETUP_TOKEN__" not in data


def test_the_status_is_served_to_the_local_setup_address(server):
    st, data = _req(server, "GET", "/api/status")
    assert st == 200 and b"already_configured" in data


def test_the_right_token_and_json_pass_the_gate(server):
    """With the right headers the request reaches the invite's own check (a made-up invite is refused there, not by the gate)."""
    st, data = _req(server, "POST", "/api/setup", json.dumps({"invite_token": "xyz"}).encode(), {
        "Content-Type": "application/json", "X-Setup-Token": S.SETUP_TOKEN})
    assert st == 400 and json.loads(data)["detail"] == "invite_token_format_invalid"


# --- the six points of auditor MAIN's read (15:30:55Z) -------------------------------------------------

def test_a_null_origin_is_refused(server):
    # A framed page or a sandboxed frame sends Origin: null; it is not the setup address.
    st, _ = _req(server, "POST", "/api/setup", GOOD_BODY, {
        "Content-Type": "application/json", "Origin": "null", "X-Setup-Token": S.SETUP_TOKEN})
    assert st == 403


@pytest.mark.parametrize("origin_host", ["127.0.0.1", "localhost"])
def test_the_setup_address_as_origin_passes_the_gate(server, origin_host, monkeypatch):
    # The backend is a closed local port, so a request past the gate ends as backend_unreachable, not as a crash.
    monkeypatch.setattr(S._Handler, "backend_url", "http://127.0.0.1:9")
    # Every browser sends its own Origin on a same-site POST: that is the good case, and it must pass the gate.
    st, data = _req(server, "POST", "/api/setup", GOOD_BODY, {
        "Content-Type": "application/json", "Origin": f"http://{origin_host}:{server}",
        "X-Setup-Token": S.SETUP_TOKEN})
    detail = json.loads(data.decode() or "{}").get("detail", "")
    assert detail not in ("forbidden_origin", "forbidden_token", "forbidden_host", "unsupported_media_type")


def test_a_foreign_host_is_refused_on_post_too(server):
    st, _ = _req(server, "POST", "/api/setup", GOOD_BODY, {
        "Content-Type": "application/json", "Host": "evil.example", "X-Setup-Token": S.SETUP_TOKEN})
    assert st == 403


def test_a_token_with_a_non_ascii_letter_is_refused_without_a_traceback(server):
    # compare_digest on str raises for non-ASCII; on bytes it is a plain refusal.
    st, _ = _req(server, "POST", "/api/setup", GOOD_BODY, {
        "Content-Type": "application/json", "X-Setup-Token": "é" * 4})
    assert st == 403


def test_a_request_that_sends_no_body_does_not_hold_the_server(server, monkeypatch):
    # One request at a time: a client that announces 100 bytes and sends none must end after timeout (1 s here),
    # and a second client must be answered in time.
    import socket
    import time
    monkeypatch.setattr(S._Handler, "timeout", 1)
    slow = socket.create_connection(("127.0.0.1", server))
    head = (b"POST /api/setup HTTP/1.1\r\nHost: 127.0.0.1:" + str(server).encode()
            + b"\r\nContent-Type: application/json\r\nX-Setup-Token: " + S.SETUP_TOKEN.encode()
            + b"\r\nContent-Length: 100\r\n\r\n")
    slow.sendall(head)
    try:
        t0 = time.monotonic()
        st, _ = _req(server, "GET", "/")
        elapsed = time.monotonic() - t0
    finally:
        slow.close()                       # the server's end waits for an open slow connection: close it even on failure
    assert st == 200
    assert elapsed < 3.0


def test_the_handler_has_a_time_limit_per_request():
    assert S._Handler.timeout == 10


def test_the_page_script_escapes_server_words_before_innerhtml():
    # The raw server words are gone from the alert HTML; each one that stays goes through esc().
    html = S.SETUP_HTML
    assert "const esc = " in html
    assert "let friendly = esc(detail);" in html
    assert "let friendly = detail;" not in html
    assert "esc(data.backend_url" in html
    assert '"+ (data.backend_url' not in html and '+ (d.node_id' not in html


def test_the_page_carries_the_name_list_words():
    html = S.SETUP_HTML
    assert "ClusterHive: connect this computer" in html
    assert "Connect this computer" in html
    assert "Paste your invitation below." in html
    assert "This invitation is not known. It may have been mistyped." in html
    assert "privacy-link" not in html and "Privacy Policy" not in html
    assert "MeshEmbed control plane" not in html and "operator dashboard" not in html
