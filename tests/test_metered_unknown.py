"""METERED-UNKNOWN-REFUSES-MODEL (auditor MAIN 01:22:14Z, 1, 2, 4; auditor-3 01:22:29Z, 01:22:46Z): on Windows only Fixed and Variable are
metered; Unrestricted is not; Unknown, no answer and any other word are unknown, and an unknown network is not refused. A metered refusal
is recorded as its own word (metered_network). The answer is kept for ten minutes. When the network is allowed again, the metered word
of that model is taken back at once (auditor MAIN 02:24:03Z)."""
import subprocess
from types import SimpleNamespace

import pytest

from meshembed_node import llm, resources

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _own_fetch_record(monkeypatch):
    # every test here starts and ends with no fetch record and no metered memory of its own: a record left behind would
    # change another test's answer (the readiness tests read it)
    monkeypatch.setattr(llm, "_LAST_FETCH_ERROR", None)
    monkeypatch.setattr(llm, "_METERED_SAID", {})
    monkeypatch.setattr(llm, "_METERED_UNTIL", {})


@pytest.mark.parametrize("word,expect", [("Fixed", True), ("Variable", True), ("Unrestricted", False), ("Unknown", None),
                                         ("", None), (None, None), ("none", None), ("weird", None)])
def test_each_cost_word_is_classified(word, expect):
    assert resources.metered_from_cost(word) is expect


def _windows_with(monkeypatch, answer, calls):
    import platform
    monkeypatch.setattr(platform, "system", lambda: "Windows")
    monkeypatch.setattr(resources, "_NET_CACHE", {"at": None, "value": None})

    def fake_run(*a, **k):
        calls.append(1)
        return SimpleNamespace(stdout=answer + "\n", returncode=0)
    monkeypatch.setattr(subprocess, "run", fake_run)


@pytest.mark.parametrize("answer,expect", [("Fixed", True), ("Variable", True), ("Unrestricted", False), ("Unknown", None),
                                           ("none", None)])
def test_the_windows_answer_is_read_through_the_classification(monkeypatch, answer, expect):
    calls = []
    _windows_with(monkeypatch, answer, calls)
    assert resources.network_is_metered() is expect


def test_two_asks_within_ten_minutes_start_one_powershell(monkeypatch):
    calls = []
    _windows_with(monkeypatch, "Fixed", calls)              # a metered answer: kept ten minutes (an unknown is kept one minute)
    now = {"t": 1000.0}
    monkeypatch.setattr(resources.__dict__.get("time", None) or __import__("time"), "monotonic", lambda: now["t"])
    resources.network_is_metered()
    now["t"] += 60
    resources.network_is_metered()
    assert len(calls) == 1
    now["t"] += resources.NET_ANSWER_TTL_S
    resources.network_is_metered()
    assert len(calls) == 2


def test_unknown_is_allowed_to_fetch_and_metered_is_not(monkeypatch):
    assert resources.weights_fetch_allowed({}, metered=None) is True
    assert resources.weights_fetch_allowed({}, metered=False) is True
    assert resources.weights_fetch_allowed({}, metered=True) is False
    assert resources.weights_fetch_allowed({"allow_metered_downloads": True}, metered=True) is True


def test_a_metered_refusal_is_recorded_as_its_own_word(monkeypatch):
    monkeypatch.setattr(resources, "network_is_metered", lambda: True)
    monkeypatch.setattr(llm, "_LIMITS", {})
    spec = llm.ModelSpec(model_id="meshembed/test-metered", file="metered.gguf", sha256="a" * 64, size_mb=1, min_ram_gb=1.0,
                         context=2048, url="https://example.invalid/metered.gguf")
    assert llm._download(spec, 5) is None
    err = llm.last_fetch_error()
    assert err["model_id"] == "meshembed/test-metered" and err["error"] == "metered_network"



def test_the_metered_line_is_written_once_while_the_answer_stays_the_same(monkeypatch, caplog):
    import logging
    monkeypatch.setattr(resources, "network_is_metered", lambda: True)
    monkeypatch.setattr(llm, "_LIMITS", {})
    monkeypatch.setattr(llm, "_METERED_SAID", {})
    spec = llm.ModelSpec(model_id="meshembed/test-once", file="o.gguf", sha256="c" * 64, size_mb=1, min_ram_gb=1.0, context=2048,
                         url="https://example.invalid/o.gguf")
    with caplog.at_level(logging.WARNING, logger="meshembed_node.llm"):
        for _ in range(5):
            assert llm._download(spec, 5) is None
    lines = [r for r in caplog.records if "not fetched" in r.getMessage()]
    assert len(lines) == 1
    assert "allow_metered" not in lines[0].getMessage()             # no advice of a setting nobody can make



def test_a_refused_model_is_tried_once_a_minute_not_at_every_stage_call(monkeypatch):
    import time as _time
    calls = []
    monkeypatch.setattr(resources, "network_is_metered", lambda: True)
    monkeypatch.setattr(resources, "weights_fetch_allowed", lambda limits, metered=None: calls.append(1) or False)
    monkeypatch.setattr(llm, "_LIMITS", {})
    monkeypatch.setattr(llm, "_METERED_SAID", {})
    monkeypatch.setattr(llm, "_METERED_UNTIL", {})
    now = {"t": 5000.0}
    monkeypatch.setattr(_time, "monotonic", lambda: now["t"])
    spec = llm.ModelSpec(model_id="meshembed/test-minute", file="mi.gguf", sha256="f" * 64, size_mb=1, min_ram_gb=1.0, context=2048,
                         url="https://example.invalid/mi.gguf")
    for _ in range(30):                                   # a second apart for half a minute: one try, and the record stays
        assert llm._download(spec, 5) is None
        now["t"] += 1.0
    assert len(calls) == 1
    assert llm.last_fetch_error()["error"] == "metered_network"
    now["t"] += llm.METERED_TRY_EVERY_S
    llm._download(spec, 5)
    assert len(calls) == 2


def test_a_metered_answer_is_kept_ten_minutes_and_an_unmetered_one_a_minute(monkeypatch):
    import time as _time
    now = {"t": 100.0}
    monkeypatch.setattr(_time, "monotonic", lambda: now["t"])
    monkeypatch.setattr(resources, "_NET_CACHE", {"at": None, "value": None})
    answers = iter([False, True, True])
    calls = []

    def fake():
        calls.append(1)
        return next(answers)
    monkeypatch.setattr(resources, "_network_is_metered_uncached", fake)
    assert resources.network_is_metered() is False            # the first ask: unmetered, kept one minute
    now["t"] += 30
    assert resources.network_is_metered() is False and len(calls) == 1
    now["t"] += 31                                            # 61 s: the minute is over, so the network is asked again
    assert resources.network_is_metered() is True and len(calls) == 2
    now["t"] += 599                                           # metered is kept ten minutes: no new ask at 599 s
    resources.network_is_metered()
    assert len(calls) == 2
    now["t"] += 2                                             # and asked again once the ten minutes are over
    resources.network_is_metered()
    assert len(calls) == 3


def test_clearing_the_record_takes_back_only_the_model_being_staged():
    llm._LAST_FETCH_ERROR = {"model_id": "meshembed/other-batch", "error": "download_failed", "at": 1}
    llm.clear_last_fetch_error("meshembed/this-stage")
    assert llm.last_fetch_error()["model_id"] == "meshembed/other-batch"
    llm.clear_last_fetch_error("meshembed/other-batch")
    assert llm.last_fetch_error() is None


def _download_env(monkeypatch, tmp_path):
    from meshembed_node import llm as L
    monkeypatch.setattr(L, "_LIMITS", {})
    monkeypatch.setattr(L, "CACHE_DIR", tmp_path)
    monkeypatch.setattr(L, "_FETCH_BACKOFF_S", (0,))
    monkeypatch.setattr(L, "_free_disk_gb", lambda path: None)
    monkeypatch.setattr(L, "_blocks_for", lambda spec: (None, False))
    return L


def test_when_the_network_is_allowed_again_the_metered_word_goes_at_once(monkeypatch, tmp_path):
    import requests
    L = _download_env(monkeypatch, tmp_path)
    spec = L.ModelSpec(model_id="meshembed/test-back", file="back.gguf", sha256="b" * 64, size_mb=1, min_ram_gb=1.0, context=2048,
                       url="https://example.invalid/back.gguf")
    monkeypatch.setattr(resources, "network_is_metered", lambda: True)
    assert L._download(spec, 5) is None
    assert L.last_fetch_error()["error"] == "metered_network"
    seen = {}

    def fake_get(*a, **k):
        seen["during"] = L.last_fetch_error()                 # read while the download is under way
        raise OSError("stop here: this test looks at the record only")
    monkeypatch.setattr(resources, "network_is_metered", lambda: False)
    monkeypatch.setitem(L._METERED_UNTIL, spec.model_id, 0.0)     # the minute of the last refusal is over: the next try comes
    monkeypatch.setattr(requests, "get", fake_get)
    L._download(spec, 5)
    assert "during" in seen and seen["during"] is None


def test_another_error_of_the_same_model_is_not_taken_back_by_the_allowing(monkeypatch, tmp_path):
    L = _download_env(monkeypatch, tmp_path)
    spec = L.ModelSpec(model_id="meshembed/test-keep", file="keep.gguf", sha256="d" * 64, size_mb=1, min_ram_gb=1.0, context=2048,
                       url="https://example.invalid/keep.gguf")
    L._record_fetch_error(spec, "disk_floor")
    monkeypatch.setattr(resources, "network_is_metered", lambda: False)
    seen = {}

    def fake_get(*a, **k):
        seen["during"] = L.last_fetch_error()
        raise OSError("stop")
    import requests
    monkeypatch.setattr(requests, "get", fake_get)
    L._download(spec, 5)
    assert seen["during"]["error"] == "disk_floor"
