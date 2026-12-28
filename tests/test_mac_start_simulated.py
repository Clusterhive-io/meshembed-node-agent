"""Mac start, simulated (developer, 2026-12-26; auditor MAIN 08:48:54Z and auditor-3 08:49:08Z): the node starts AS ON A MAC,
with the REAL Encoder and the room rule. Passes when:
  - the child prints no traceback, and the stub receives /get_job polls whose body says os "Darwin";
  - the models offered in the poll body are exactly the ones with room: 16,000 MB free: both; 1,536 MB free:
    only the 470 MB one (512 MB left after the 1,024 MB reserve); memory unreadable: none, and the node still polls;
  - the control: with the room check replaced by "always yes", 1,536 MB offers both (so the 1.5 GB case is red
    without the rule);
  - at 1,536 MB the log names the two models without room (encoder.no_room).
Simulated, not a Mac: see macstart_child.py for what is replaced. The Mac's own updater, launchd and log are not run."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit
NODE_AGENT = Path(__file__).resolve().parents[1]
CHILD = Path(__file__).resolve().with_name("macstart_child.py")
MODELS = "intfloat/sim-small=470,intfloat/sim-medium=1100"
SMALL, MEDIUM = "intfloat/sim-small", "intfloat/sim-medium"


class _Stub(BaseHTTPRequestHandler):
    seen: list = []
    bodies: list = []
    pinned: list = []

    def _reply(self, code=200, body=b"{}"):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):                                      # noqa: N802
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n)
        self.seen.append(self.path)
        reply = {"ok": True, "node_number": 1, "resource_limits": None, "pinned_models": list(_Stub.pinned)}
        if self.path.startswith("/get_job"):
            try:
                _Stub.bodies.append(json.loads(raw or b"{}"))
            except ValueError:
                _Stub.bodies.append({})
        self._reply(200, json.dumps(reply).encode())

    def do_GET(self):                                       # noqa: N802
        self.seen.append(self.path)
        self._reply(404, b"{}")

    def log_message(self, *a):                              # quiet
        pass


def _run_mac(home, *, avail, models=MODELS, room="", polls=3, timeout_s=150.0):
    """Start the node as on a Mac with the given free memory. Returns (poll bodies, child output)."""
    env = dict(os.environ, MESHEMBED_SIM_AVAIL_MB=str(avail), MESHEMBED_SIM_MODELS=models)
    if room:
        env["MESHEMBED_SIM_ROOM"] = room
    _Stub.seen, _Stub.bodies = [], []
    _Stub.pinned = [m.split("=")[0] for m in models.split(",") if m]
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Stub)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{srv.server_address[1]}"
    p = subprocess.Popen([sys.executable, str(CHILD), str(NODE_AGENT), url, str(home)],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding="utf-8", errors="replace", env=env)
    try:
        t0 = time.time()
        while time.time() - t0 < timeout_s:
            if len(_Stub.bodies) >= polls:
                break
            if p.poll() is not None:
                break
            time.sleep(0.5)
    finally:
        if p.poll() is None:
            p.kill()
        out = p.stdout.read() if p.stdout else ""
        srv.shutdown()
    return list(_Stub.bodies), out


def _offered(body):
    return sorted(m.get("model_id", "") for m in body.get("installed_models") or [])


def _check_start(bodies, out):
    assert "Traceback" not in out, "traceback in the Mac start:\n" + out[-2000:]
    assert bodies, "no /get_job poll reached the stub:\n" + out[-2000:]
    assert bodies[-1].get("os") == "Darwin", f"poll says os={bodies[-1].get('os')!r}"
    want = re.search(r'^version = "([^"]+)"', (NODE_AGENT / "pyproject.toml").read_text(encoding="utf-8"), re.M).group(1)
    assert bodies[-1].get("agent_version") == want, f"poll says agent_version={bodies[-1].get('agent_version')!r}, want {want!r}"


@pytest.mark.parametrize("avail", [16000], ids=["plenty_16_GB"])
def test_plenty_of_memory_offers_both(tmp_path, avail):
    bodies, out = _run_mac(tmp_path / "home", avail=avail)
    _check_start(bodies, out)
    assert _offered(bodies[-1]) == sorted([SMALL, MEDIUM]), _offered(bodies[-1])


def test_one_and_a_half_gb_offers_only_the_small_model(tmp_path):
    bodies, out = _run_mac(tmp_path / "home", avail=1536)
    _check_start(bodies, out)
    assert _offered(bodies[-1]) == [SMALL], _offered(bodies[-1])
    assert "encoder.no_room" in out, "no room line for the models that do not fit:\n" + out[-2000:]
    line = next(ln for ln in out.splitlines() if "encoder.no_room" in ln)
    assert "sim-medium" in line and "sim-small" not in line, line


def test_control_always_yes_offers_both_at_one_and_a_half_gb(tmp_path):
    bodies, out = _run_mac(tmp_path / "home", avail=1536, room="always")
    _check_start(bodies, out)
    assert _offered(bodies[-1]) == sorted([SMALL, MEDIUM]), _offered(bodies[-1])


def test_memory_unreadable_offers_none_and_still_polls(tmp_path):
    bodies, out = _run_mac(tmp_path / "home", avail="unreadable")
    _check_start(bodies, out)
    assert _offered(bodies[-1]) == [], _offered(bodies[-1])
