"""The Linux adapter through a real Unix socket (auditor-3 08:13:08Z): a stand-in server behind the socket answers the health
route and the chat, whole and streamed; the adapter's start, renewal and stop go into the request file as the duty expects.
No launcher runs here; the yield of the duty is not part of this test."""
import http.server
import json
import pathlib
import shutil
import socketserver
import tempfile
import threading

import pytest

from meshembed_node import serve_duty as SDY
from meshembed_node import serve_platform as SPF
from test_serve_duty import PINS
from test_serve_mvp import NOW, _key, _plan

pytestmark = pytest.mark.unit

CHAT = {"messages": [{"role": "user", "content": "hi"}]}


class _Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _out(self, body, ctype="application/json"):
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._out(b"{}")

    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if req.get("stream"):
            self._out(b'data: {"choices":[{"delta":{"content":"a"}}]}\n\n'
                      b'data: {"choices":[{"delta":{},"finish_reason":"stop"}]}\n\n'
                      b"data: [DONE]\n\n", "text/event-stream")
        else:
            self._out(json.dumps({"choices": [{"message": {"content": "a"}}],
                                  "usage": {"prompt_tokens": 3, "completion_tokens": 1}}).encode())


class _Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


@pytest.fixture
def stand_in():
    d = pathlib.Path(tempfile.mkdtemp(prefix="lx", dir="/tmp"))      # short: a Unix socket path stays under 107 bytes
    sock = d / "s.sock"
    srv = _Server(str(sock), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield d, sock
    srv.shutdown()
    srv.server_close()
    shutil.rmtree(d, ignore_errors=True)


def _chat(plat, body):
    conn = plat.connect(10.0)
    try:
        conn.request("POST", "/v1/chat/completions", body=json.dumps(body).encode("utf-8"),
                     headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        return resp.status, resp.read().decode("utf-8")
    finally:
        conn.close()


def test_the_linux_adapter_through_a_real_socket(stand_in):
    d, sock = stand_in
    req = d / "request.json"
    plat = SPF.LinuxServePlatform(unit=d / "no-unit", sock=sock, running=d / "running.json", request=req)
    assert plat.health() is True
    env = {"plan": {"plan_id": "lx-1", "expires_at": 1000, "model_sha": "m", "ctx": 512, "slots": 1, "draft_sha": None},
           "sig": "x", "kid": "k"}
    plat.start(env)
    assert json.loads(req.read_text())["action"] == "start"
    status, text = _chat(plat, CHAT)                                   # a whole answer
    assert status == 200 and json.loads(text)["choices"][0]["message"]["content"] == "a"
    status, text = _chat(plat, dict(CHAT, stream=True))                # a streamed answer, ended by [DONE]
    assert status == 200 and '"content":"a"' in text and "[DONE]" in text
    assert plat.renew(dict(env, plan=dict(env["plan"], expires_at=2000))) is True
    assert json.loads(req.read_text())["action"] == "renew"
    plat.stop("paused")
    assert json.loads(req.read_text()) == {"action": "stop", "reason": "paused"}


def test_the_duty_drives_the_linux_adapter_through_the_real_serve_once(stand_in):
    """auditor-3 08:15:14Z: ServeDuty with the Linux adapter and the REAL serve_once; the server behind the socket is the only
    stand-in. The start is asserted FIRST (a model name outside PINS would never start, and the rest would be green for nothing)."""
    d, sock = stand_in
    req, run = d / "request.json", d / "running.json"
    _, trust = _key()
    jobs = [{"req_id": "r1", "body": {"model": "meshembed/qwen3-4b-q8", "messages": [{"role": "user", "content": "hi"}]}},
            {"req_id": "r2", "stream": True, "body": {"model": "meshembed/qwen3-4b-q8", "messages": [{"role": "user", "content": "hi"}]}}]
    posts = []

    def post(path, body, timeout):
        posts.append((path, json.loads(json.dumps(body))))
        if path.endswith("/next"):
            return (200, jobs.pop(0)) if jobs else (204, None)
        return 200, {"accepted": True}

    gate, clk, spawned = [None], [NOW], []
    plat = SPF.LinuxServePlatform(unit=d / "no-unit", sock=sock, running=run, request=req)
    duty = SDY.ServeDuty("node-a", post, gate=lambda: gate[0], paused=lambda: False, stage=lambda s: True,
                         model_id_for=lambda s: "meshembed/qwen3-4b-q8", request=req, sock=sock, clock=lambda: clk[0],
                         trusted=trust, spawn=spawned.append, platform=plat)
    plan = _plan(draft_sha=None)
    duty.on_get_job({"pinned_models": PINS, "serve_plans": [plan]})
    while spawned:
        spawned.pop(0)()
    duty.on_get_job({"pinned_models": PINS, "serve_plans": [plan]})
    assert json.loads(req.read_text())["action"] == "start"           # first: the start reached the request file
    run.write_text(json.dumps({"plan_id": "sv-1"}))
    duty.tick()                                                       # the whole job r1
    r1 = [b for p, b in posts if p == "/nodes/serve/result" and b.get("req_id") == "r1"]
    assert len(r1) == 1 and r1[0].get("ok") is True                   # its answer posted once, ok
    duty.tick()                                                       # the streamed job r2
    frames = [b for p, b in posts if p == "/nodes/serve/frames" and b.get("req_id") == "r2"]
    assert frames and frames[-1].get("done") is True and frames[-1].get("ok") is True   # the frames, the last one done and ok
    assert not [b for p, b in posts if p == "/nodes/serve/result" and b.get("req_id") == "r2"]   # no result for the stream
    gate[0] = "owner_memory"
    duty.tick()                                                       # the gate says owner memory: an end, with that reason
    assert json.loads(req.read_text()) == {"action": "stop", "reason": "owner_memory"}
