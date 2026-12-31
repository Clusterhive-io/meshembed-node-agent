"""The opener's own line: an error there is the answer engine_down, sent (the question is not left unanswered).
Red without the change in serve_client.py (auditor MAIN 19:29:11Z, 1; auditor-3 19:29:34Z). Pure: any machine."""
import pytest

from meshembed_node import serve_client as SC

pytestmark = pytest.mark.unit


def _boom(timeout):
    raise OSError("the opener could not open the server's socket")


def test_forward_with_an_opener_that_raises_answers_engine_down_and_does_not_escape():
    ok, code = SC.forward({"model": "m", "messages": []}, opener=_boom)
    assert (ok, code) == (False, "engine_down")


def test_forward_with_an_opener_that_raises_a_non_os_error_is_still_an_answer():
    def weird(timeout):
        raise RuntimeError("refused:not_ready")
    ok, code = SC.forward({"model": "m", "messages": []}, opener=weird)
    assert (ok, code) == (False, "engine_down")


class _Frames:
    def __init__(self):
        self.sent = []

    def send(self, pieces, done=False, ok=True, code=None):
        self.sent.append((list(pieces), done, ok, code))


def test_stream_job_with_an_opener_that_raises_posts_engine_down_and_returns_it():
    frames = []

    def post(*a, **k):
        frames.append((a, k))
        return 200, {"accepted": True}                 # the frame is taken: no retry of the same sequence

    job = {"req_id": "r1", "body": {"model": "m", "messages": []}}
    ok, code = SC.stream_job(post, "n1", job, opener=_boom)
    assert (ok, code) == (False, "engine_down")
    assert len(frames) == 1, "exactly one frame post: the answer, not a keepalive"
    text = repr(frames[0])
    assert "engine_down" in text and "done" in text, "the one frame is the final one with the code"
    assert "True" in text and "False" in text, "done is True and ok is False"


# ---- auditor MAIN 19:30:38Z, 3: through serve_once, each path with an opener that raises: exactly one answer, engine_down
def _once(job, monkeypatch=None, tools=False):
    posts = []
    answers = []

    def post(path, payload, timeout):
        posts.append(path)
        if path == "/nodes/serve/next":
            return 200, job
        answers.append((path, payload))
        return 200, {}

    if tools and monkeypatch is not None:
        monkeypatch.setattr(SC.serve_tools, "available", lambda: True)
    res = SC.serve_once(post, "n1", ["m"], decide=lambda: (True, "ok"), opener=_boom, stopper=lambda r: None,
                        serving={"running": True}, wait_s=0.01)
    return res, answers


def test_serve_once_whole_answer_with_an_opener_that_raises_answers_exactly_once_with_engine_down():
    job = {"req_id": "r1", "body": {"model": "m", "messages": []}, "stream": False, "tools": False}
    res, answers = _once(job)
    assert len(answers) == 1, "exactly one answer to the server"
    assert "engine_down" in repr(answers[0][1]), "the answer says engine_down"
    assert res.startswith("failed:"), res


def test_serve_once_streamed_answer_in_pieces_with_an_opener_that_raises_answers_exactly_once_with_engine_down():
    job = {"req_id": "r2", "body": {"model": "m", "messages": []}, "stream": True, "tools": False}
    res, answers = _once(job)
    assert len(answers) == 1, "exactly one answer to the server"
    assert "engine_down" in repr(answers[0][1])
    assert res.startswith("failed:"), res


def test_serve_once_with_tools_and_an_opener_that_raises_answers_exactly_once_with_engine_down(monkeypatch):
    job = {"req_id": "r3", "body": {"model": "m", "messages": []}, "stream": False, "tools": True}
    res, answers = _once(job, monkeypatch=monkeypatch, tools=True)
    assert len(answers) == 1, "exactly one answer to the server"
    assert "engine_down" in repr(answers[0][1])
    assert res.startswith("failed:"), res
