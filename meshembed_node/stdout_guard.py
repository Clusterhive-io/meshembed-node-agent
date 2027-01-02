"""Keep standard output for the one answer (developer2, 2026-12-31; auditor MAIN 19:16:00Z point 3).

Inside json_stdout_guard() every write to file descriptor 1 (Python's or a native library's, e.g. torch on Windows) goes to
standard error; emit_json_line() writes the answer to the real standard output, after the guard or inside it."""
from __future__ import annotations

import contextlib
import json
import os
import sys
from typing import Any, Iterator

_real_fd: "int | None" = None


@contextlib.contextmanager
def json_stdout_guard() -> Iterator[None]:
    global _real_fd
    sys.stdout.flush()
    saved = os.dup(1)
    _real_fd = saved
    os.dup2(2, 1)                      # fd 1 now points where fd 2 points: native writes too
    saved_stream = sys.stdout
    sys.stdout = sys.stderr            # and Python's print() too
    try:
        yield
    finally:
        sys.stdout.flush()
        sys.stdout = saved_stream
        os.dup2(saved, 1)
        os.close(saved)
        _real_fd = None


def emit_json_line(data: Any) -> None:
    """One line of JSON to the real standard output (the saved one inside the guard, else the normal one)."""
    line = (json.dumps(data) + "\n").encode("utf-8")
    if _real_fd is not None:
        os.write(_real_fd, line)
    else:
        os.write(1, line)
