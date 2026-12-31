"""The serving interface per operating system (S-1 of the chat cut, auditor-3 2026-12-27 rev 1, section 5).

One small interface, the same questions for every system: is the serving part there, start, renew, stop, what runs, the last
result, health, and open the connection. The Linux adapter below holds the pieces that were in serve_duty.py, moved WITHOUT a
change of their bodies (part 2 of S-1): the launcher's unit path and its check (`linux_unit_ok`, the check `why_off` used),
the request file, the launcher's record and result, the server's health route and its Unix connection.
serve_duty.py imports them back under their old names, so the existing tests and callers keep working.
Windows and Mac adapters are not in this file (S-2, W-1 and M-1 of the cut).
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Optional, Protocol

from . import serve_client as SC

LAUNCH_PATH_UNIT = Path("/etc/systemd/system/meshembed-serve-launch.path")

RUNNING = Path("/var/lib/meshembed-serve-launch/running.json")   # F-3: the ROOT launcher's record of what it started

REQUEST = Path.home() / ".meshembed" / "serve-request"

STAGING = Path.home() / ".meshembed" / "serve-models"

HEALTH_TIMEOUT_S = 2.0


def _write_request(path: Path, text: str) -> None:
    """0600, owned by us, no symlink followed (as serve_client.request_stop)."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        os.write(fd, text.encode())
    finally:
        os.close(fd)


def launcher_running_plan(path: Path = RUNNING) -> Optional[str]:
    """F-3b: the plan the root launcher last STARTED (null after a stop, or once its unit stopped by itself).
    Unreadable or malformed -> None (= not known to run: never ready on it)."""
    try:
        d = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    pid = d.get("plan_id") if isinstance(d, dict) else None
    return pid if isinstance(pid, str) and pid else None


def socket_ok(sock: Path = SC.SOCKET, timeout: float = HEALTH_TIMEOUT_S) -> bool:
    """The unit answers its health route on the Unix socket (llama-server GET /health -> 200)."""
    try:
        conn = SC._UnixHTTPConnection(str(sock), timeout)
        try:
            conn.request("GET", "/health")
            return conn.getresponse().status == 200
        finally:
            conn.close()
    except (OSError, Exception):
        return False


def linux_unit_ok(unit: Path = LAUNCH_PATH_UNIT) -> bool:
    """The launcher's unit is installed as the root's regular file, not a link (the check `why_off` made, moved here unchanged)."""
    try:
        st = unit.lstat()
        return st.st_uid == 0 and unit.is_file() and not unit.is_symlink()
    except OSError:
        return False


class ServePlatform(Protocol):
    """The questions of one operating system's serving part. A system's request channel is its own business (the Linux
    adapter holds the request file it was given); the questions do not name a path."""

    def present(self) -> bool: ...                                  # is the serving part installed here
    def start(self, envelope: Any) -> None: ...                     # ask for a start of one signed envelope (the launcher verifies again)
    def renew(self, envelope: Any) -> bool: ...                     # renew in place: False = not asked; the duty then starts at once
    def stop(self, reason: str) -> None: ...                        # ask for a stop, with the closed reason
    def running(self) -> Optional[str]: ...                         # what runs: the plan id, or None
    def last_result(self) -> Any: ...                               # the launcher's last run record, or None
    def health(self) -> bool: ...                                   # the server answers its health route
    def connect(self, timeout: float) -> Any: ...                   # open a connection to the server


class LinuxServePlatform:
    """The Linux adapter: the launcher's systemd path unit, the request file it was given, the launcher's record, the
    server's Unix socket."""

    def __init__(self, unit: Path = LAUNCH_PATH_UNIT, sock: Path = SC.SOCKET, running: Path = RUNNING,
                 request: Path = REQUEST) -> None:
        self._unit = unit
        self._sock = sock
        self._running = running
        self._request = request

    def present(self) -> bool:
        return linux_unit_ok(self._unit)

    def start(self, envelope: Any) -> None:
        _write_request(self._request, json.dumps({"action": "start", "plan": envelope}))

    def renew(self, envelope: Any) -> bool:
        _write_request(self._request, json.dumps({"action": "renew", "plan": envelope}))
        return True

    def stop(self, reason: str) -> None:
        SC.request_stop(reason, self._request)

    def running(self) -> Optional[str]:
        return launcher_running_plan(self._running)

    def last_result(self) -> Any:
        from . import serve_duty as SD          # lazy: the record reader stays in serve_duty (tests patch it there)
        return SD._launch_result()

    def health(self) -> bool:
        return socket_ok(self._sock)

    def connect(self, timeout: float) -> Any:
        return SC._UnixHTTPConnection(str(self._sock), timeout)
