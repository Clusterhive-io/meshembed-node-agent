"""The output pipe's reader: only the thread (auditor-3 01:40:50Z, 2). The keeping is OutputKeeper's (win_launch_watch.py: bounded,
under a lock, nothing in a message, may_send_question hangs on it). This thread reads until the pipe ends, hands every chunk to the
keeper, and is quiet on an error. The read itself is handed in (Windows: ReadFile on the pipe's reading end); tests use a fake."""
import logging
import threading
from typing import Any, Callable

_log = logging.getLogger("meshembed.win_pipe_reader")


class PipeReader:
    def __init__(self, read: Callable[[int], bytes], keeper: Any) -> None:
        self._read = read
        self._keeper = keeper
        self._ended = threading.Event()
        self.failed = False                         # True when the reader ended by an error, not by the pipe's end
        self._thread = threading.Thread(target=self._run, name="pipe-reader", daemon=True)

    def start(self) -> None:
        self._thread.start()

    def _run(self) -> None:
        try:
            while True:
                chunk = self._read(4096)
                if not chunk:                       # the pipe ended: the reader ends with it
                    break
                self._keeper.feed(chunk)
        except Exception as ex:                     # noqa: BLE001 -- a broken pipe ends the reader; the name only is logged
            self.failed = True
            _log.warning("output pipe reader failed: %s", type(ex).__name__)
        finally:
            self._ended.set()

    def ended(self, timeout: float = 0.0) -> bool:
        return self._ended.wait(timeout)


def must_end_server(reader: "PipeReader", process_alive: bool) -> bool:
    """A reader that ended by an error while the server is alive: nobody empties the pipe any more, so the server is ended
    like one that has gone by itself (word server_ended; the next plan starts it anew) (auditor-3 01:43:36Z)."""
    return bool(reader.failed) and bool(process_alive)
