"""SEALED-MISMATCH through the worker's loop (developer, 2026-12-26; auditor MAIN 13:55:57Z): one assignment whose sealed
flag and envelope disagree, handed out by a stub server; the worker in a fresh interpreter with a spy encoder.
Passes when: the encoder was never called, exactly one report went out, its error is the word, its embeddings are empty.
The control (sealed true with a reply address) calls the encoder: the branch is the one that stops it. Red without the branch."""
import json
import os
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from meshembed_node.crypto import encrypt_multi_object, generate_x25519_keypair

pytestmark = pytest.mark.unit
NODE_AGENT = Path(__file__).resolve().parents[1]
CHILD = Path(__file__).resolve().with_name("sealed_loop_child.py")
PRIV, PUB = generate_x25519_keypair()
REPLY_TO = "cd" * 32


class _Stub(BaseHTTPRequestHandler):
    assignment = None
    reports = []
    handed = False

    def _json(self, code, obj):
        body = json.dumps(obj).encode() if obj is not None else b""
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):                                     # noqa: N802
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n)
        if self.path.startswith("/report_result"):
            _Stub.reports.append(json.loads(raw or b"{}"))
            return self._json(200, {"accepted": True, "next_status": "completed"})
        if self.path.startswith("/get_job"):
            if _Stub.assignment is not None and not _Stub.handed:
                _Stub.handed = True
                return self._json(200, {"assignment": _Stub.assignment, "pinned_models": [], "ok": True})
            return self._json(200, {"assignment": None, "pinned_models": [], "ok": True})
        return self._json(200, {"node_number": 1, "ok": True, "resource_limits": None, "pinned_models": []})

    def log_message(self, *a):
        pass


def _run(tmp_path, *, sealed, reply_to):
    env_obj = {"texts": ["hello"]}
    if reply_to:
        env_obj["reply_to"] = reply_to
    envelope = encrypt_multi_object([PUB], env_obj)
    _Stub.assignment = {"job_id": "job-sl", "subjob_id": "sub-sl", "chunk_index": 0, "callback_token": "tok",
                        "encrypted_payload": envelope, "sealed_results": sealed, "timeout_seconds": 120}
    _Stub.reports, _Stub.handed = [], False
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Stub)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ, SIM_PRIV=PRIV, SIM_PUB=PUB)
    p = subprocess.Popen([sys.executable, str(CHILD), str(NODE_AGENT), f"http://127.0.0.1:{srv.server_address[1]}",
                          str(home)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding="utf-8",
                         errors="replace", env=env)
    try:
        t0 = time.time()
        while time.time() - t0 < 120 and not _Stub.reports:
            time.sleep(0.5)
        time.sleep(1.0)                                    # a late second report would show here
    finally:
        p.kill()
        out = p.stdout.read() if p.stdout else ""
        srv.shutdown()
    called = (home / "ENCODE_CALLED").exists()
    return list(_Stub.reports), called, out


def test_a_piece_marked_unsealed_with_a_reply_address_fails_before_any_encode(tmp_path):
    reports, called, out = _run(tmp_path, sealed=False, reply_to=REPLY_TO)
    assert "Traceback" not in out, out[-1500:]
    assert called is False, "the encoder was called: vectors would be computed for a piece that must not carry them"
    assert len(reports) == 1, f"reports: {len(reports)}"
    assert reports[0]["status"] == "failed"
    assert reports[0]["error"] == "reply_to_on_unsealed_job"
    assert reports[0].get("embeddings") in ([], None)


def test_control_a_sealed_piece_with_its_reply_address_does_encode(tmp_path):
    reports, called, out = _run(tmp_path, sealed=True, reply_to=REPLY_TO)
    assert "Traceback" not in out, out[-1500:]
    assert called is True, "the sealed piece was not encoded"
