"""CALLER-QUIET (auditor-3 00:20:35Z, item 4): ANSWERING is set from the job's arrival until its result is posted, and is
not set while the node waits for a question. The flag only chooses the moment for the restart; it cannot cut an answer."""
from __future__ import annotations

import pytest

from meshembed_node import serve_client as SC
from test_serve_client import backend, engine  # noqa: F401  (the fake engine and backend of the serve tests)

pytestmark = pytest.mark.unit


def _seen_by_path(post, seen):
    def wrapped(path, body, timeout):
        seen[path] = SC.ANSWERING.is_set()
        return post(path, body, timeout)
    return wrapped


def test_answering_is_off_while_waiting_and_on_until_the_result(engine):
    sock, _ = engine
    post, calls = backend({"req_id": "r" * 32, "model": "m", "body": {"messages": [{"role": "user", "content": "x"}]}})
    seen = {}
    assert SC.serve_once(_seen_by_path(post, seen), "n1", ["m"], decide=lambda: (True, "ok"), sock=sock) == "served"
    assert seen["/nodes/serve/next"] is False                  # the wait for a question is not an answer
    assert seen["/nodes/serve/result"] is True                 # the result is posted while the answer is in progress
    assert SC.ANSWERING.is_set() is False                      # and it is off again once the job is done


def test_answering_is_cleared_when_the_result_post_fails(engine):
    sock, _ = engine
    post, _calls = backend({"req_id": "r" * 32, "model": "m", "body": {"messages": [{"role": "user", "content": "x"}]}})

    def failing(path, body, timeout):
        if path == "/nodes/serve/result":
            raise RuntimeError("backend unreachable")
        return post(path, body, timeout)
    with pytest.raises(RuntimeError):
        SC.serve_once(failing, "n1", ["m"], decide=lambda: (True, "ok"), sock=sock)
    assert SC.ANSWERING.is_set() is False                      # a failed attempt never leaves the node looking busy
