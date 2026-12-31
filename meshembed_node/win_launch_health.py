"""The bare health probe of the server (auditor-3 02:10:08Z, health; 02:12:17Z, 2 and 3): GET /health over the socket, 2 seconds
in all, 200 is yes; everything else (503 while the model loads, no socket, a refused connection, the time over) is no. Never an
exception. Not through the adapter: the adapter waits for the end of the keeping, and the worker ends the keeping only on a good
health; the two would wait for each other.

At the deadline the caller shuts the socket down (both ways, errors ignored), which wakes a reader that is still reading; the
asking thread then closes its response and its connection and ends. So a server that drips its answer leaves no thread behind."""
import socket
import threading
from typing import Callable, List

from meshembed_node.win_connection import SocketHTTPConnection

HEALTH_TIMEOUT_S = 2.0
THREAD_NAME = "health-probe"


def _ask(path: str, sock_factory: Callable, out: List, socks: List, resps: List, conns: List) -> None:
    def factory(p, timeout):
        s = sock_factory(p, timeout)
        socks.append(s)                       # the caller can reach it at the deadline
        return s
    try:
        conn = SocketHTTPConnection(path, timeout=HEALTH_TIMEOUT_S, sock_factory=factory)
        conns.append(conn)
        conn.request("GET", "/health")
        resp = conn.getresponse()
        resps.append(resp)                    # with Connection: close, the response holds the socket (not the connection)
        out.append(resp.status == 200)
    except Exception:                         # noqa: BLE001 -- every failure is 'no'; the name is not needed here
        out.append(False)
    finally:
        for r in resps:
            try:
                r.close()
            except Exception:                 # noqa: BLE001
                pass
        for c in conns:
            try:
                c.close()
            except Exception:                 # noqa: BLE001
                pass


def probe(path: str, sock_factory: Callable) -> bool:
    """True only for a 200 answer within HEALTH_TIMEOUT_S, all of it together. sock_factory is REQUIRED (auditor-3 02:14:39Z):
    leaving it out is a TypeError at the call, never a 'no' that nobody sees."""
    out: List = []
    socks: List = []
    resps: List = []
    conns: List = []
    t = threading.Thread(target=_ask, args=(path, sock_factory, out, socks, resps, conns), daemon=True, name=THREAD_NAME)
    t.start()
    t.join(HEALTH_TIMEOUT_S)
    if t.is_alive():
        for s in list(socks):                 # wake the reader: the thread then closes its own response and connection
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        return False
    return bool(out and out[0])
