"""The Windows socket factory for the server's socket file (auditor-3 21:49:15Z, the factory; auditor MAIN 21:50:38Z).

The pure parts (the address bytes, the length check) are tested on any machine. The ctypes calls (WSASocketW, connect,
closesocket) run only on Windows and are exercised by the rows job, not here. Rules: the handle is not inheritable
(WSA_FLAG_NO_HANDLE_INHERIT: the agent starts other programs); the handle has one owner from the start (wrapped at once;
a failed wrap closes it); a connect that waits is bounded (a time limit is set before the connect); the path is asked
for its length before any call (under 108 bytes, the sockaddr_un limit); argtypes and restype are set for every call
(a handle is 64 bits wide)."""
import select
import socket
import threading
import time
from typing import Callable

AF_UNIX_WINDOWS = 1                 # AF_UNIX on Windows is 1 (ws2def.h)
SOCK_STREAM = 1
IPPROTO_IP = 0
WSA_FLAG_OVERLAPPED = 0x01
WSA_FLAG_NO_HANDLE_INHERIT = 0x80
WSAEWOULDBLOCK = 10035
SOCKADDR_UN_MAX = 110               # the family (2 bytes) + the path (108) on Windows: passed in full, zero-filled (auditor-3 21:57:29Z, 3)
CONNECT_LIMIT_S = 5.0               # the server is on this computer: a short limit for connecting; the long one holds for the answer
PATH_MAX_BYTES = 107                # the path in UTF-8, ended by a zero: 108 bytes at most


RECV_SLICE_S = 0.25                 # a reader waits in slices this long and looks at the mark between them (auditor MAIN 22:54:36Z)


class WakeableSocket(socket.socket):
    """A socket whose reader is woken by shutdown on Windows, where shutdown, close and read-side shutdown were each seen NOT to
    wake a reader blocked in another thread (rows of run 52403342062). shutdown sets a mark and then calls the real one; recv
    and recv_into wait in select slices of at most RECV_SLICE_S and answer 0 (the end) once the mark is set. The socket's own
    time limit holds as before. No second handle, no closing under a reader."""

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._mark = threading.Event()

    def shutdown(self, how: int) -> None:
        self._mark.set()
        try:
            super().shutdown(how)
        except OSError:
            pass

    def recv_into(self, buffer, nbytes: int = 0, flags: int = 0) -> int:
        limit = self.gettimeout()
        deadline = None if limit is None else time.monotonic() + limit
        while True:
            if self._mark.is_set():
                return 0
            if deadline is None:
                wait = RECV_SLICE_S
            else:
                left = deadline - time.monotonic()
                if left <= 0:
                    raise socket.timeout("timed out")
                wait = min(RECV_SLICE_S, left)
            readable, _, _ = select.select([self], [], [], wait)
            if readable:
                return super().recv_into(buffer, nbytes, flags)

    def recv(self, bufsize: int, flags: int = 0) -> bytes:
        buf = bytearray(bufsize)
        n = self.recv_into(buf, bufsize, flags)
        return bytes(buf[:n])


def sockaddr_un_bytes(path: str) -> bytes:
    """The sockaddr_un of a path, 110 bytes in all: the family (1, two bytes, little-endian), the path in UTF-8, a zero, and
    zeros to the end. Refused before any call when the path is too long (auditor-3 21:49:15Z: the length asked before)."""
    encoded = path.encode("utf-8")
    if len(encoded) > PATH_MAX_BYTES:
        raise ValueError("the socket path is too long for AF_UNIX")
    raw = AF_UNIX_WINDOWS.to_bytes(2, "little") + encoded + b"\x00"
    return raw + b"\x00" * (SOCKADDR_UN_MAX - len(raw))


def make_factory(ws2: object = None) -> Callable[[str, float], socket.socket]:
    """A factory for SocketHTTPConnection on Windows. `ws2` is the ws2_32 library (ctypes.WinDLL("ws2_32")); tests pass a fake.
    Calling the factory on a machine without it raises at once, not in the middle of a question."""
    if ws2 is None:
        import ctypes                                  # Windows only: the module imports nowhere else
        ws2 = ctypes.WinDLL("ws2_32", use_last_error=True)

    import ctypes

    wsa_socket = ws2.WSASocketW
    wsa_socket.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint, ctypes.c_uint]
    wsa_socket.restype = ctypes.c_size_t                # SOCKET is UINT_PTR: 64 bits wide
    connect = ws2.connect
    connect.argtypes = [ctypes.c_size_t, ctypes.c_char_p, ctypes.c_int]
    connect.restype = ctypes.c_int
    closesocket = ws2.closesocket
    closesocket.argtypes = [ctypes.c_size_t]
    closesocket.restype = ctypes.c_int
    WSAGetLastError = ws2.WSAGetLastError
    WSAGetLastError.restype = ctypes.c_int
    last_error = ctypes.get_last_error                 # read right after the call, through use_last_error (auditor 21:57:24Z, 2)

    def factory(path: str, timeout: float) -> socket.socket:
        addr = sockaddr_un_bytes(path)                 # first: the length is asked before any call
        handle = wsa_socket(AF_UNIX_WINDOWS, SOCK_STREAM, IPPROTO_IP, None, 0,
                            WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT)
        if handle == ctypes.c_size_t(-1).value:
            raise OSError(last_error(), "the socket could not be made")
        try:
            s = WakeableSocket(AF_UNIX_WINDOWS, SOCK_STREAM, IPPROTO_IP, fileno=handle)   # one owner from here on
        except BaseException:
            closesocket(handle)                        # a failed wrap closes the handle: nothing is left open
            raise
        try:
            s.setblocking(False)                       # a raw blocking connect would wait without end: bounded by select below
            buf = ctypes.create_string_buffer(addr, len(addr))
            if connect(handle, buf, len(addr)) != 0:
                err = last_error()
                if err != WSAEWOULDBLOCK:
                    raise OSError(err, "the socket could not connect")
                # on Windows a failed connect comes in the EXCEPTIONAL list only: both lists are asked (auditor 21:57:24Z, 1)
                _, writable, failed = select.select([], [s], [s], CONNECT_LIMIT_S)
                if s in failed:
                    raise OSError(s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR), "the socket could not connect")
                if not writable:
                    raise TimeoutError("the connect did not finish within the limit")
                if s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) != 0:
                    raise OSError("the socket could not connect")
            s.setblocking(True)
            s.settimeout(timeout)                      # the time limit holds for every later call too
        except BaseException:
            s.close()
            raise
        return s

    return factory
