"""N-C61 SERVE-NO-KIT-FOLDER (auditor-3): an OSError in the start branch of the root launcher ends as a refusal word
with the plan's id in result.json (like the limits applier's refused:io_error), never as a traceback out of run()."""
from __future__ import annotations

import json

import pytest

from test_serve_mvp import NOW, _request, _stage, host  # noqa: F401  (the launcher fixture)
from test_serve_launch_f3 import _go, _running, _start

pytestmark = pytest.mark.unit


def test_n_c61_an_os_error_in_the_start_is_a_refusal_with_the_plan_id(host):
    m = _stage(host, b"model-bytes")
    req = _request(host, _start(host, "sv-A", "n-A", m))

    def systemctl_missing(*a):
        host["calls"].append(a)
        if a and a[0] == "restart":
            raise FileNotFoundError(2, "No such file or directory", "systemctl")
    host["systemctl"] = systemctl_missing

    assert _go(host, req) == "refused:io_error"                           # a word, not an exception out of run()
    assert _running(host) is None                                         # nothing is left recorded as running
    doc = json.loads((host["tmp"] / "state" / "result.json").read_text())
    assert doc["result"] == "refused:io_error" and doc["plan_id"] == "sv-A"


# --- N-C61 mend (auditor-3 00:17:01Z): a missing kit folder is the same case; only a start is turned into a word ---

import os
import shutil

import pytest as _pt  # noqa: F811  (kept separate so the block reads on its own)
from meshembed_node import serve_launch as SL
from test_serve_launch_f3 import _running, _start
from test_serve_mvp import _key, _plan, _stage


def _go_over(h, req, now=NOW, **over):
    _, trust = _key()
    t = h["tmp"]
    args = dict(state=t / "state", now=now, etc=t / "etc", models=t / "models", units=t / "units",
                systemctl=h["systemctl"], nid="node-a", trusted=trust, gid_of=lambda name: os.getgid(),
                unit_active=lambda unit: True,
                settings={"threads": 4, "repack_flag": "--no-repack", "memory_max_mb": 6000, "cpu_quota_pct": 400})
    args.update(over)
    return SL.run(req, "meshembed", **args)


def _missing_group(name):
    raise KeyError(f"getgrnam(): name not found: {name!r}")


@pytest.mark.parametrize("folder", ["etc", "models", "units"])
def test_n_c61_a_missing_kit_folder_is_a_refusal_word_with_the_plan_id(host, folder):
    m = _stage(host, b"model-bytes")
    req = _request(host, _start(host, "sv-A", "n-A", m))
    shutil.rmtree(host["tmp"] / folder)
    assert _go_over(host, req) == "refused:io_error"
    doc = json.loads((host["tmp"] / "state" / "result.json").read_text())
    assert doc["result"] == "refused:io_error" and doc["plan_id"] == "sv-A"
    assert _running(host) == "absent"                                     # nothing was recorded as running


def test_n_c61_a_missing_group_is_the_same_word(host):
    m = _stage(host, b"model-bytes")
    req = _request(host, _start(host, "sv-A", "n-A", m))
    assert _go_over(host, req, gid_of=_missing_group) == "refused:io_error"
    doc = json.loads((host["tmp"] / "state" / "result.json").read_text())
    assert doc["result"] == "refused:io_error" and doc["plan_id"] == "sv-A"


def test_n_c61_an_old_plan_keeps_running_when_the_new_start_fails_before_its_restart(host):
    m = _stage(host, b"model-bytes")
    assert _go_over(host, _request(host, _start(host, "sv-OLD", "n-OLD", m))) == "started:sv-OLD"
    shutil.rmtree(host["tmp"] / "etc")
    req = _request(host, _start(host, "sv-NEW", "n-NEW", m))
    assert _go_over(host, req, now=NOW + 61) == "refused:io_error"
    assert _running(host) == "sv-OLD"                                     # the old server really runs on; the record says so


def test_n_c61_a_stop_with_an_os_error_stays_an_error(host):
    def systemctl_missing(*a):
        raise FileNotFoundError(2, "No such file or directory", "systemctl")
    host["systemctl"] = systemctl_missing
    req = _request(host, {"action": "stop", "reason": "plan_revoked"})
    with _pt.raises(FileNotFoundError):
        _go_over(host, req)
