"""The connection to the server's socket file, as the Windows launcher makes it (auditor-3 19:54:22Z, the connection):
an ordinary http.client connection whose `sock` is a socket made from an AF_UNIX handle. On Windows the handle comes from
ws2_32 (the caller's `sock_factory`); the time limit, shutdown and close are Python's own. Here, on Linux, the factory is
the same AF_UNIX socket, so the logic is tested where it can be. The Windows rows are the next piece."""
import http.client
import socket
from typing import Any, Callable, Optional

SHUTDOWN_WAKE_S = 2.0       # the asker gone: the engine learns it within this (auditor-3, the five rows)


def _af_unix(path: str, timeout: float) -> socket.socket:
    """Python on Windows has no AF_UNIX: the caller must hand a factory there (auditor MAIN 21:40:37Z, 4). A connect that
    fails closes its socket before the error goes on (3)."""
    if not hasattr(socket, "AF_UNIX"):
        raise RuntimeError("no AF_UNIX on this Python: a socket factory (the ws2_32 handle) is needed")
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.settimeout(timeout)
        s.connect(path)
    except BaseException:
        s.close()
        raise
    return s


class SocketHTTPConnection(http.client.HTTPConnection):
    """An HTTP connection to the socket file. connect() makes the socket with sock_factory (Windows: from the ws2_32 handle).
    The shutdown that wakes a reader is stream_job's own (it keeps the socket before the head is read); there is no second road."""

    def __init__(self, path: str, timeout: float,
                 sock_factory: Optional[Callable[[str, float], socket.socket]] = None) -> None:
        if sock_factory is None and not hasattr(socket, "AF_UNIX"):
            raise RuntimeError("no AF_UNIX on this Python: a socket factory (the ws2_32 handle) is needed")
        super().__init__("localhost", timeout=timeout)
        self._path = path
        self._factory = sock_factory or _af_unix

    def connect(self) -> None:
        self.sock = self._factory(self._path, self.timeout)
