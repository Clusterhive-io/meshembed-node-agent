"""REGISTER-DROPS-SETTINGS, guard (auditor MAIN 2026-12-27T10:20:28Z): the settings file is read BEFORE the server is asked; a
file there but unreadable stops the registration with nothing sent; a failed write leaves the old file whole; a file that
cannot be read at save time is not written over (the new settings go to .env.new); a 422 detail is printed only as a plain word."""
import argparse
import os

import pytest

from meshembed_node import __main__ as M
from meshembed_node import env_merge

pytestmark = pytest.mark.unit

TOKEN = "ab" * 32


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / ".meshembed").mkdir()
    return tmp_path


def _args(**kw):
    base = dict(backend="https://b.example", invite=TOKEN, node_id=None, json=False, no_save=False,
                force=False, fresh=False)
    base.update(kw)
    return argparse.Namespace(**base)


def test_an_unreadable_settings_file_sends_nothing_and_stops(home, monkeypatch, capsys):
    (home / ".meshembed" / ".env").write_text("MESHEMBED_NODE_PRIVKEY=abc\n")
    monkeypatch.setattr(env_merge, "read_before", lambda path: None)
    sent = []
    import requests
    monkeypatch.setattr(requests, "post", lambda *a, **k: sent.append((a, k)))
    with pytest.raises(SystemExit) as e:
        M._cmd_register(_args())
    assert e.value.code == 1
    assert sent == [], "no request goes to the server when the file cannot be read"
    assert "nothing was sent" in capsys.readouterr().err


def test_a_failed_write_leaves_the_old_file_whole(home, monkeypatch):
    env = home / ".meshembed" / ".env"
    env.write_text("MESHEMBED_NODE_PRIVKEY=abc\nMESHEMBED_NODE_ID=1\n")
    before = env.read_text()

    def boom(src, dst):
        raise OSError("disk full")
    monkeypatch.setattr(os, "replace", boom)
    with pytest.raises(OSError):
        env_merge.write_atomic(env, env_merge.merge_env(before, {"MESHEMBED_NODE_ID": "2"}))
    assert env.read_text() == before, "the old file is whole after a failed write"


def test_a_file_that_cannot_be_read_at_save_time_is_not_written_over(home, monkeypatch):
    env = home / ".meshembed" / ".env"
    env.write_text("MESHEMBED_NODE_PRIVKEY=abc\n")
    before = env.read_text()
    monkeypatch.setattr(env_merge, "read_before", lambda path: None)
    M._save_credentials("https://b.example", "77", "k-new")
    assert env.read_text() == before, "the old file is untouched"
    fallback = home / ".meshembed" / ".env.new"
    assert "MESHEMBED_NODE_API_KEY=k-new" in fallback.read_text()


def test_a_normal_save_keeps_the_signing_key(home):
    env = home / ".meshembed" / ".env"
    env.write_text("MESHEMBED_NODE_PRIVKEY=abc\nMESHEMBED_NODE_ID=1\n")
    M._save_credentials("https://b.example", "77", "k-new", old_text=env.read_text())
    text = env.read_text()
    assert "MESHEMBED_NODE_PRIVKEY=abc" in text and "MESHEMBED_NODE_API_KEY=k-new" in text and "MESHEMBED_NODE_ID=77" in text


def test_a_422_list_detail_is_not_printed(home, monkeypatch, capsys):
    import requests

    class _Resp:
        status_code = 422

        def json(self):
            return {"detail": [{"loc": ["body", "invite_token"], "input": "SECRET-INVITE-VALUE"}]}

    def fake_post(*a, **k):
        raise requests.HTTPError("422 Client Error", response=_Resp())
    monkeypatch.setattr(requests, "post", fake_post)
    with pytest.raises(SystemExit):
        M._cmd_register(_args())
    err = capsys.readouterr().err
    assert "SECRET-INVITE-VALUE" not in err
    assert "refused the request (422)" in err


def test_a_plain_word_detail_is_printed(home, monkeypatch, capsys):
    import requests

    class _Resp:
        status_code = 409

        def json(self):
            return {"detail": "hardware_already_registered"}

    def fake_post(*a, **k):
        raise requests.HTTPError("409 Client Error", response=_Resp())
    monkeypatch.setattr(requests, "post", fake_post)
    with pytest.raises(SystemExit):
        M._cmd_register(_args())
    assert "hardware_already_registered" in capsys.readouterr().err


class _OkResp:
    status_code = 200

    def raise_for_status(self):
        return None

    def json(self):
        return {"node_id": "nid-1", "api_key": "k-new-1", "node_number": 9}


def _fail_replace_of_env(monkeypatch):
    import os as _os
    real = _os.replace

    def picky(src, dst):
        if str(dst).endswith(".env"):
            raise PermissionError("another program holds .env")
        return real(src, dst)
    monkeypatch.setattr(_os, "replace", picky)


def test_a_failed_write_after_a_good_answer_keeps_the_new_key_in_env_new(home, monkeypatch, capsys):
    """auditor MAIN 11:25:40Z: the write fails AFTER the server answered: the new key stays in .env.new, the old file whole,
    one plain sentence, exit 1."""
    import requests
    env = home / ".meshembed" / ".env"
    env.write_text("MESHEMBED_NODE_PRIVKEY=abc\nMESHEMBED_NODE_ID=1\n")
    before = env.read_text()
    monkeypatch.setattr(requests, "post", lambda *a, **k: _OkResp())
    _fail_replace_of_env(monkeypatch)
    with pytest.raises(SystemExit) as e:
        M._cmd_register(_args())
    assert e.value.code == 1
    assert env.read_text() == before, "the old file is whole"
    fallback = (home / ".meshembed" / ".env.new").read_text()
    assert "MESHEMBED_NODE_API_KEY=k-new-1" in fallback and "MESHEMBED_NODE_PRIVKEY=abc" in fallback
    err = capsys.readouterr().err
    assert ".env.new" in err and "k-new-1" not in err, "the sentence names the file; the key is not printed"


def test_an_unreadable_file_sends_nothing_and_says_so(home, monkeypatch, capsys):
    import requests
    (home / ".meshembed" / ".env").write_bytes(b"\xff\xfe\x00 not text at all \x80\x81")
    sent = []
    monkeypatch.setattr(requests, "post", lambda *a, **k: sent.append(a) or _OkResp())
    with pytest.raises(SystemExit) as e:
        M._cmd_register(_args())
    assert e.value.code == 1 and sent == [], "a file that is not text: nothing sent"
    assert "nothing was sent" in capsys.readouterr().err


def test_no_save_does_not_read_the_file_and_sends_the_request(home, monkeypatch):
    import requests
    (home / ".meshembed" / ".env").write_bytes(b"\xff\xfe\x80\x81")
    monkeypatch.setattr(env_merge, "read_before", lambda path: (_ for _ in ()).throw(AssertionError("read")))
    sent = []
    monkeypatch.setattr(requests, "post", lambda *a, **k: sent.append(a) or _OkResp())
    try:
        M._cmd_register(_args(no_save=True))
    except SystemExit:
        pass
    assert len(sent) == 1, "with --no-save the request goes out; the file is not read"


def test_the_setup_server_save_reports_a_failed_write(home, monkeypatch):
    from meshembed_node import setup_server as S
    env = home / ".meshembed" / ".env"
    env.write_text("MESHEMBED_NODE_PRIVKEY=abc\n")
    before = env.read_text()
    _fail_replace_of_env(monkeypatch)
    assert S._save_credentials("https://b.example", "77", "k-new-2", old_text=before) is False
    assert env.read_text() == before
    assert "MESHEMBED_NODE_API_KEY=k-new-2" in (home / ".meshembed" / ".env.new").read_text()


def test_the_setup_server_save_says_true_when_written(home):
    from meshembed_node import setup_server as S
    env = home / ".meshembed" / ".env"
    env.write_text("MESHEMBED_NODE_PRIVKEY=abc\n")
    assert S._save_credentials("https://b.example", "77", "k-3", old_text=env.read_text()) is True
    assert "MESHEMBED_NODE_PRIVKEY=abc" in env.read_text()
