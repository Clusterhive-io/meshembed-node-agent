"""INSTALL-LOG-KEY, the Windows job (developer 2026-12-27): a stub backend on 127.0.0.1.

argv: [port (0 = any), mode, count-file]. POST /nodes/register answers a MADE-UP key (msh_node_ + 64 hex, never a real one)
and a node number; every other path is 404, so the installer fails AFTER the registration, at its handshake.
mode "normal": the whole answer. mode "cut": the answer is cut after the whole key (its length is promised, the rest is not sent, the
connection is closed): an error nobody catches, after the registration. mode "early": /healthz answers 404, so the installer
stops before the registration (no registration is wanted). Each registration adds one to the count-file, so
the test can say how many there were. Prints the port on its first line and runs until killed.
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

FAKE_KEY = "msh_node_" + "3" * 64          # made up: the test looks for exactly this value in the output and in the log
MODE = sys.argv[2] if len(sys.argv) > 2 else "normal"
COUNT_FILE = sys.argv[3] if len(sys.argv) > 3 else ""


def _count_one() -> None:
    if not COUNT_FILE:
        return
    try:
        with open(COUNT_FILE, "r", encoding="utf-8") as f:
            n = int((f.read().strip() or "0"))
    except (OSError, ValueError):
        n = 0
    with open(COUNT_FILE, "w", encoding="utf-8") as f:
        f.write(str(n + 1))


class _H(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(length)
        if self.path.rstrip("/") == "/nodes/register":
            _count_one()
            body = json.dumps({"node_id": "t" * 32, "api_key": FAKE_KEY, "node_number": 1}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            if MODE == "cut":
                cut_at = body.index(FAKE_KEY.encode()) + len(FAKE_KEY) + 1     # after the whole key and its closing quote
                self.send_header("Content-Length", str(len(body) + 200))   # promised more than is sent
                self.end_headers()
                self.wfile.write(body[:cut_at])
                self.wfile.flush()
                self.close_connection = True
                return
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        body = b'{"detail":"not_found"}'
        self.send_response(404)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.rstrip("/") == "/healthz" and MODE != "early":   # the installer's pre-flight: 200, as a server does (not in "early")
            body = json.dumps({"status": "ok"}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        return


if __name__ == "__main__":
    srv = HTTPServer(("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 0), _H)
    print(srv.server_address[1], flush=True)
    srv.serve_forever()
