"""Three findings of auditor MAIN 2027-01-01 15:38:46Z (point 4), one head, tests first:
1. INSTALLER-HEALTH-ACCEPTS-ANY-PAGE: the Windows installer's /healthz check takes only the answer "ok", without a redirect.
2. INSTALLER-REGISTER-ANSWER-NOT-JSON: the register command's answer is read inside a try; a sentence, no traceback.
3. AGENT-FOLLOWS-REDIRECTS: every call that carries a key or an invitation refuses redirects (a 3xx is an error, nothing is sent on)."""
import re
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
PS1 = (ROOT / "install.ps1").read_text(encoding="utf-8")
MAIN = (ROOT / "meshembed_node" / "__main__.py").read_text(encoding="utf-8")
WORKER = (ROOT / "meshembed_node" / "worker.py").read_text(encoding="utf-8")


def _call_text(src, start):
    """The text of one call from its opening '(' to the matching ')'."""
    i = src.index("(", start)
    depth = 0
    for j in range(i, len(src)):
        if src[j] == "(":
            depth += 1
        elif src[j] == ")":
            depth -= 1
            if depth == 0:
                return src[start:j + 1]
    raise AssertionError("unclosed call")


def test_health_check_takes_exactly_ok_and_refuses_redirects():
    block = PS1[PS1.index('$health = Invoke-WebRequest -Uri "$BackendUrl/healthz"'):][:1200]
    assert "-MaximumRedirection 0" in block
    assert "Trim() -cne 'ok'" in block or "-cne 'ok'" in block
    assert "Something between this computer and MeshEmbed answers in its place" in PS1


def test_the_register_answer_is_read_inside_a_try_with_a_sentence():
    i = MAIN.index("data = resp.json()")
    before = MAIN[max(0, i - 400):i]
    assert "try:" in before[before.rfind("\n", 0, len(before) - 1) - 200:] or "try:" in before
    after = MAIN[i:i + 500]
    assert "except ValueError" in after
    assert "the invitation is still good" in after


def test_a_redirect_on_register_is_an_error_with_the_sentence_and_nothing_is_sent_on():
    call = _call_text(MAIN, MAIN.index("requests.post(f\"{backend}/nodes/register\""))
    assert "allow_redirects=False" in call
    tail = MAIN[MAIN.index("allow_redirects=False"):MAIN.index("allow_redirects=False") + 600]
    assert "300 <=" in tail and "the invitation is still good" in tail


@pytest.mark.parametrize("needle", [
    'requests.post(f"{base}{path}"',
    "requests.post(\n        f\"{base}{path}\"",
    'requests.post(\n                f"{cfg.backend_url}/report_result"',
    'requests.post(f"{cfg.backend_url}{path}", json=body, headers=_headers(cfg.api_key)',
    'requests.get(f"{cfg.backend_url}{path}", headers=_headers(cfg.api_key)',
    'requests.post(f"{cfg.backend_url}{path}", json=body, headers={**headers',
])
def test_every_call_with_a_key_or_an_invitation_refuses_redirects(needle):
    assert needle in WORKER, needle
    call = _call_text(WORKER, WORKER.index(needle))
    assert "allow_redirects=False" in call, needle


def test_every_requests_call_in_the_backend_paths_names_redirects_explicitly():
    # any requests.post/get in worker.py to the backend (the key is in its headers) names allow_redirects
    starts = [m.start() for m in re.finditer(r"requests\.(post|get)\(", WORKER)]
    for s in starts:
        call = _call_text(WORKER, s)
        if "_headers(" in call or "headers={**headers" in call or "report_result" in call:
            assert "allow_redirects=False" in call, WORKER[s:s + 80]


def test_a_307_is_refused_and_the_key_is_not_sent_to_the_other_address():
    # a local server answers 307 to a second address and counts what arrives there (AGENT-FOLLOWS-REDIRECTS, tried)
    import http.server
    import threading
    import sys as _sys
    hits = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            if self.path == "/start":
                self.send_response(307)
                self.send_header("Location", f"http://127.0.0.1:{srv2.server_address[1]}/elsewhere")
                self.end_headers()
            else:
                hits.append(self.headers.get("Authorization"))
                self.send_response(200)
                self.end_headers()

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    srv2 = http.server.HTTPServer(("127.0.0.1", 0), H)
    for s_ in (srv, srv2):
        threading.Thread(target=s_.serve_forever, daemon=True).start()
    try:
        _sys.path.insert(0, str(ROOT))
        from meshembed_node import worker
        with pytest.raises(RuntimeError, match="redirect"):
            worker._post(f"http://127.0.0.1:{srv.server_address[1]}", "/start", {}, "made-up-key")
        assert hits == []
    finally:
        _sys.path.remove(str(ROOT))
        srv.shutdown()
        srv2.shutdown()


def test_the_handshake_refuses_redirects_with_the_sentence_and_no_retries():
    # auditor MAIN 15:54:40Z, a): the handshake carries the key; a redirect is the sentence at once, not five tries
    i = PS1.index('-Uri "$BackendUrl/register_node"')
    block = PS1[i - 300:i + 200]
    assert "-MaximumRedirection 0" in PS1[i - 300:i + 200]
    end = PS1.index("Start-Sleep -Seconds 2", i)
    assert "Something between this computer and MeshEmbed answers in its place" in PS1[i:end + 200]
    assert "FailWithDiagnostic" in PS1[i:end + 200]


def test_the_pause_tool_usage_names_small_letters_and_underscore_only():
    assert "usage: -Action Pause -Code <small letters and _ only, no digits>" in PS1
    assert "-Code <small letters and _ only, no digits>" in PS1
    assert "'^[a-z_]{1,40}$'" in PS1


def test_refuse_redirect_says_nothing_about_the_invitation():
    i = WORKER.index("def _refuse_redirect")
    body = WORKER[i:WORKER.index("\n\n\n", i)]
    assert "nothing was sent on" in body
    assert "invitation" not in body


def test_powershell_51_gets_the_302_back_at_the_health_question_and_the_handshake():
    # auditor MAIN 2027-01-01 (Dell 3, PowerShell 5.1.26100): without SilentlyContinue a login page's 302 is a plain error with no
    # Response, and the person reads "Could not reach". With it the 302 comes back and the right sentence follows.
    h = PS1.index('$health = Invoke-WebRequest -Uri "$BackendUrl/healthz"')
    hblock = PS1[h:h + 700]
    assert "-MaximumRedirection 0 -ErrorAction SilentlyContinue" in hblock
    i = PS1.index('-Uri "$BackendUrl/register_node"')
    hs = PS1[i:i + 1600]
    assert "-ErrorAction SilentlyContinue" in hs
    assert "if ($null -eq $resp)" in hs
    assert hs.index("if ($resp.StatusCode -ge 300") < hs.index("if ($resp.StatusCode -eq 200)")
    assert "Something between this computer and MeshEmbed answers in its place" in hs
    # the catch stays for PowerShell 7 (a redirect raises there)
    assert "$hcode = [int]$_.Exception.Response.StatusCode" in PS1
