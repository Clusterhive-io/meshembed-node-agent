"""LIMITS-DIR-MISSING (developer, 0.3.94) and the refusal report.

(a) The limits units and the serve-launch unit create every folder their ReadWritePaths need before they run
    (systemd refuses a unit whose writable folder is absent). Each unit has one ExecStartPre=+ mkdir -p line that names
    them. mkdir -p is used, not install -d: it leaves an existing folder's mode alone. The live check (remove the
    folder, start the unit, folder back) runs on a host and is not in this file.
(b) The launcher writes the plan id (checked against the plan verifier's own id form) into result.json. The duty
    reports a refusal of ITS plan as refused:<word> at the first refusal, and never starts the plan again. Exclusions
    are never reported. The launcher asks the one refusal that can heal by itself (limits) once more after 10 s.
"""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

import pytest

from meshembed_node import serve_duty as SDY
from meshembed_node import serve_launch as SL

from test_serve_duty import PINS, w  # noqa: F401  (the duty world fixture)
from test_serve_mvp import NOW, _plan, _request, _run, _stage, host  # noqa: F401  (the launcher fixture)

pytestmark = pytest.mark.unit
ROOT = Path(__file__).resolve().parents[1]
INSTALL = (ROOT / "install.sh").read_text()



# --- (b) the launcher names the plan -----------------------------------------------------------------------------------

def test_a_refused_start_names_its_plan_in_the_result(host):
    marker = host["tmp"] / "paused"
    marker.write_text("paused by the owner")
    m = _stage(host, b"model-bytes")
    req = {"action": "start", "plan": _plan(model_sha=m, draft_sha=None)}
    assert _run(host, _request(host, req), pause_marker=marker) == "refused:node_paused"
    doc = json.loads((host["tmp"] / "state" / "result.json").read_text())
    assert doc == {"result": "refused:node_paused", "at": NOW, "plan_id": "sv-1"}


@pytest.mark.parametrize("req, expect", [
    ({"action": "start", "plan": {"plan": {"plan_id": "sv-9"}}}, "sv-9"),
    ({"action": "start", "plan": {"plan": {"plan_id": "sp-" + "a" * 40}}}, "sp-" + "a" * 40),
    ({"action": "stop", "reason": "paused"}, None),
    ({"action": "start", "plan": "junk"}, None),
    ({"action": "start", "plan": {"plan": {"plan_id": 7}}}, None),
    ({"action": "start", "plan": {"plan": {"plan_id": "x" * 129}}}, None),           # longer than the verifier allows
    ({"action": "start", "plan": {"plan": {"plan_id": "sv-1\nREFUSED"}}}, None),     # a newline in a label
    ({"action": "start", "plan": {"plan": {"plan_id": 'sv-1", "x": "y'}}}, None),    # quotes in a label
    ({"action": "start", "plan": {"plan": {"plan_id": ""}}}, None),
    (None, None),
])
def test_the_request_plan_id_is_read_only_as_a_label_of_the_verifier_form(req, expect):
    assert SL._request_plan_id(req) == expect


# --- (b) the duty reads only a refusal of its own plan ---------------------------------------------------------------

@pytest.mark.parametrize("code, word", [
    ("refused:limits_reconcile_failed", "limits_failed"),
    ("refused:model_disk_floor", "disk_floor"),
    ("refused:model_not_staged", "model_missing"),
    ("refused:model_sha_mismatch", "model_sha"),
    ("refused:model_staging_not_regular_or_not_owned", "model_file"),
    ("refused:split_serve_active", "split_active"),
    ("refused:some_new_word", "other"),
    ("systemctl_failed", "other"),
])
def test_each_refusal_word_maps_to_one_of_the_seven_reasons(code, word):
    assert SDY.refusal_of({"result": code, "at": NOW, "plan_id": "sv-1"}, "sv-1") == (f"refused:{word}", NOW)


@pytest.mark.parametrize("res", [
    {"result": "refused:start_rate_limited", "at": NOW, "plan_id": "sv-1"},
    {"result": "refused:node_paused", "at": NOW, "plan_id": "sv-1"},
    {"result": "refused:plan_expires_too_soon", "at": NOW, "plan_id": "sv-1"},
    {"result": "refused:renewal_differs", "at": NOW, "plan_id": "sv-1"},
    {"result": "refused:renewal_limits_failed", "at": NOW, "plan_id": "sv-1"},
    {"result": "started:sv-1", "at": NOW, "plan_id": "sv-1"},
    {"result": "stopped:paused", "at": NOW, "plan_id": "sv-1"},
    {"result": "refused:model_not_staged", "at": NOW, "plan_id": "sv-2"},   # another plan
    {"result": "refused:model_not_staged", "at": NOW},                        # no plan id: not reported
    {"result": "refused:model_not_staged", "plan_id": "sv-1"},                # no time: not reported
    {"result": "", "at": NOW, "plan_id": "sv-1"},
    None,
    "junk",
])
def test_only_a_refusal_of_this_plan_is_reported(res):
    assert SDY.refusal_of(res, "sv-1") is None


def _result(tmp_path, monkeypatch):
    res = tmp_path / "result.json"
    monkeypatch.setattr(SDY, "LAUNCH_RESULT", res)
    return res


def _launcher_says(w, res, code, at):
    w.req.write_text("")                                  # the launcher has consumed the request
    res.write_text(json.dumps({"result": code, "at": at, "plan_id": "sv-1"}))


def _poll(d, env):
    d.on_get_job({"pinned_models": PINS, "serve_plans": [env]})


def test_the_first_refusal_is_reported_and_the_plan_is_not_started_again(w, monkeypatch, tmp_path):
    res = _result(tmp_path, monkeypatch)
    w.running = None                                      # the launcher runs nothing
    d = w.duty()
    env = _plan(draft_sha=None)
    _poll(d, env)
    assert w.request() == {"action": "start", "plan": env}
    _launcher_says(w, res, "refused:limits_reconcile_failed", NOW)
    st = d.status()
    assert st["reason"] == "refused:limits_failed" and st["ready"] is False and st["plan_id"] == "sv-1"
    w.t = NOW + 600
    _poll(d, env)
    assert w.request() is None                            # no second start: the nonce would refuse it as replayed


def test_before_any_refusal_the_duty_says_not_answering(w, monkeypatch, tmp_path):
    _result(tmp_path, monkeypatch)                        # no result file yet
    w.running = None
    d = w.duty()
    env = _plan(draft_sha=None)
    _poll(d, env)
    assert d.status()["reason"] == "unit_not_answering"


def test_an_excluded_refusal_is_never_reported(w, monkeypatch, tmp_path):
    res = _result(tmp_path, monkeypatch)
    w.running = None
    d = w.duty()
    env = _plan(draft_sha=None)
    _poll(d, env)
    w.req.write_text("")
    for at in (NOW, NOW + 1):
        _launcher_says(w, res, "refused:start_rate_limited", at)
        _poll(d, env)
        assert d.status()["reason"] == "unit_not_answering"


# --- (b) the launcher's one more reconcile (LIMITS-RETRY), through the real start with its nonce store --------------

def _limits_says(answers):
    calls = []

    def reconcile():
        calls.append(1)
        return answers[min(len(calls), len(answers)) - 1]
    return reconcile, calls


def test_a_limits_failure_that_heals_in_one_more_try_starts_the_plan(host, monkeypatch):
    sleeps = []
    monkeypatch.setattr(SL.time, "sleep", sleeps.append)
    m = _stage(host, b"model-bytes")
    reconcile, calls = _limits_says(["start_failed", "applied"])
    req = {"action": "start", "plan": _plan(model_sha=m, draft_sha=None)}
    assert _run(host, _request(host, req), limits_reconcile=reconcile) == "started:sv-1"
    assert len(calls) == 2 and sleeps == [SL.LIMITS_RETRY_S]


def test_a_limits_failure_twice_is_refused_with_the_plan_id(host, monkeypatch):
    sleeps = []
    monkeypatch.setattr(SL.time, "sleep", sleeps.append)
    m = _stage(host, b"model-bytes")
    reconcile, calls = _limits_says(["start_failed", "start_failed"])
    req = {"action": "start", "plan": _plan(model_sha=m, draft_sha=None)}
    assert _run(host, _request(host, req), limits_reconcile=reconcile) == "refused:limits_reconcile_failed"
    assert len(calls) == 2 and sleeps == [SL.LIMITS_RETRY_S]
    assert host["calls"] == []                            # no unit touched
    doc = json.loads((host["tmp"] / "state" / "result.json").read_text())
    assert doc["plan_id"] == "sv-1" and doc["result"] == "refused:limits_reconcile_failed"


# --- (a) the installer's units create what they write to ---------------------------------------------------------------

def _unit(marker: str) -> str:
    start = INSTALL.index(marker)
    return INSTALL[start:INSTALL.index("\nUNIT\n", start)]


def _writable(tokens):
    return {t for t in tokens if t.startswith("/") and not t.startswith("-")}


def _mapped(unit: str) -> set:
    """The folders systemd makes for a unit: StateDirectory= under /var/lib, ConfigurationDirectory= under /etc."""
    out = set()
    for ln in unit.splitlines():
        if ln.startswith("StateDirectory="):
            out |= {"/var/lib/" + t for t in ln.split("=", 1)[1].split()}
        elif ln.startswith("ConfigurationDirectory="):
            out |= {"/etc/" + t for t in ln.split("=", 1)[1].split()}
    return out


def test_no_unit_makes_its_folders_with_an_execstartpre_or_an_extra_unit_any_more():
    # host run 12-24 (sandbox node, systemd 252): ExecStartPre=+ cannot make a folder its unit's ReadWritePaths need
    # (226/NAMESPACE before it runs); the folder units tried next are not built either: systemd's own options come first
    assert "ExecStartPre=+/bin/mkdir" not in INSTALL and "ExecStartPre=+/usr/bin/install" not in INSTALL
    assert "meshembed-state-dirs" not in INSTALL and "meshembed-serve-dirs" not in INSTALL


def test_the_limits_appliers_have_systemds_own_folders_for_every_path_they_write_to():
    rw = re.search(r'local rw="([^"]*)"', INSTALL).group(1).split()
    required = _writable(rw)
    assert required == {"/var/lib/meshembed-limits-apply", "/etc/systemd/system/meshembed-node.service.d",
                        "/etc/systemd/system/meshembed-serve.service.d",
                        "/etc/systemd/system/meshembed-serve-nodraft.service.d"}
    # both modes (apply and reconcile) come from one loop, so one unit text covers them
    unit = _unit('meshembed-limits-$mode.service" << UNIT')
    assert required <= _mapped(unit)
    assert "StateDirectory=meshembed-limits-apply" in unit
    assert "ReadWritePaths=$rw" in unit


def test_the_serve_launcher_has_systemds_own_folders_for_what_it_writes_to():
    unit = _unit("meshembed-serve-launch.service << UNIT")
    rw = re.search(r"^ReadWritePaths=(.*)$", unit, re.M).group(1).split()
    required = _writable(rw)
    assert required == {"/var/lib/meshembed-serve-launch", "/srv/mesh-di/models",
                        "/etc/systemd/system/meshembed-serve.service.d",
                        "/etc/systemd/system/meshembed-serve-nodraft.service.d"}
    # /srv/mesh-di/models comes with the kit: the installer makes it (not the unit), as before
    assert "install -d -m 0755 -o root -g root /etc/meshembed-node /var/lib/meshembed-serve-launch /srv/mesh-di/models" in INSTALL
    assert required - {"/srv/mesh-di/models"} <= _mapped(unit)
