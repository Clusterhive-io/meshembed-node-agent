"""An invite used before, on a machine already enrolled: a SUCCESS, also as JSON (developer2, 2026-12-31; auditor MAIN
19:40:48Z point 4). Before this change the sentence went to standard output as plain text; with the guard it went to
standard error, the installer read nothing and called it a failure. Tests first: red on d2a81ba79.
The machine keeps what stands on disk; the answer carries no key."""
from __future__ import annotations

import json
import sys
import types

import pytest

pytestmark = pytest.mark.unit


class _Resp:
    status_code = 409

    def json(self):
        return {"detail": "invite_token_already_used"}


def _run(monkeypatch, json_out: bool):
    import requests
    from meshembed_node import __main__ as m

    def _post(*a, **k):
        raise requests.HTTPError(response=_Resp())
    monkeypatch.setattr("requests.post", _post)
    monkeypatch.setitem(sys.modules, "meshembed_node.fingerprint",
                        types.SimpleNamespace(collect_fingerprint=lambda: ("fp", None, False)))
    monkeypatch.setattr(m, "_enrolled_here", lambda backend: "N-0007")
    args = types.SimpleNamespace(backend="http://sbx:28080", invite="a" * 64, node_id=None, json=json_out,
                                 no_save=True, force=False, fresh=False)
    with pytest.raises(SystemExit) as ex:
        m._cmd_register(args)
    return ex.value.code


def test_already_enrolled_with_json_is_a_json_success_without_a_key(monkeypatch, capfd):
    code = _run(monkeypatch, json_out=True)
    out, _err = capfd.readouterr()
    assert code == 0
    lines = [line for line in out.splitlines() if line.strip()]
    assert len(lines) == 1, out
    data = json.loads(lines[0])
    assert data == {"already_enrolled": True, "node_id": "N-0007"}
    assert "api_key" not in data


def test_already_enrolled_without_json_keeps_the_plain_sentence(monkeypatch, capfd):
    code = _run(monkeypatch, json_out=False)
    out, _err = capfd.readouterr()
    assert code == 0
    assert "already enrolled" in out and "N-0007" in out
