"""Mac idle release and reload, simulated (developer, 2026-12-26; auditor-3 08:49:24Z point 2, auditor MAIN 08:49:26Z):
a model is LOADED by an encode, the idle wait passes and the node releases it, the model stays OFFERED in installed_models,
and the next request loads it again. The release line says heap_trim=False (a Mac does no heap trim) and no
release_failed is logged. In-process: the real Encoder; replaced only the pin table, the download and hash, the ST model
(a stub whose encode returns vectors; the weights are not loaded), the psutil free-memory reading (16,000 MB), the cgroup
and split reads, and the heap trim (False, as on a Mac). Nothing is downloaded and no weights are read.
"""
from __future__ import annotations

import logging
import time

import numpy as np
import pytest

pytestmark = pytest.mark.unit

MIB = 1024 * 1024
SMALL, MEDIUM = "intfloat/sim-small", "intfloat/sim-medium"
SIZES = {SMALL: 470 * MIB, MEDIUM: 1100 * MIB}


class _VM:
    def __init__(self, avail):
        self.available = avail


class _FakeST:
    def __init__(self, path, device=None, **kw):
        self.path = path

    def encode(self, texts, **kw):
        return np.ones((len(texts), 4), dtype=np.float32)


@pytest.fixture
def mac(monkeypatch, tmp_path):
    import psutil
    import meshembed_node.membudget as mb
    from meshembed_node import embed_pins, encoder as enc, split_handoff

    def fake_prepare(model_id, table=None, *, download=None):
        if model_id not in SIZES:
            raise embed_pins.PinError(f"not_pinned:{model_id}")
        d = tmp_path / "pins" / model_id.replace("/", "__")
        d.mkdir(parents=True, exist_ok=True)
        with open(d / "weights.bin", "wb") as f:
            f.truncate(SIZES[model_id])
        return str(d)

    monkeypatch.setattr(psutil, "virtual_memory", lambda: _VM(16000.0 * MIB))
    monkeypatch.setattr(mb, "cgroup_memory",
                        lambda *a, **k: {"limit": None, "high": None, "max": None, "current": None, "inactive_file": None})
    monkeypatch.setattr(split_handoff, "split_running", lambda: False)
    monkeypatch.setattr(embed_pins, "prepare", fake_prepare)
    monkeypatch.setattr(embed_pins, "weights_sha", lambda model_id, table=None: ("sim-" + model_id).ljust(64, "0"))
    monkeypatch.setattr(embed_pins, "load_table", lambda path=None: {k: {"files": {"weights.bin": "0" * 64}, "revision": "sim"} for k in SIZES})
    monkeypatch.setattr(enc, "_ST", _FakeST)
    monkeypatch.setattr(enc, "_HAVE_ST", True)
    monkeypatch.setattr(enc, "_apply_precision", lambda st, name: st)
    monkeypatch.setattr(enc, "_compute_model_sha", lambda st, name: ("sim-" + name).ljust(64, "0"))
    monkeypatch.setattr(enc, "_malloc_trim", lambda: False)                  # a Mac: no glibc heap trim
    monkeypatch.setenv("MESHEMBED_EMBED_IDLE_TTL_S", "1")
    monkeypatch.setenv("MESHEMBED_EMBED_ROOM_CHECK", "1")
    return enc


def test_idle_release_keeps_the_model_offered_and_the_next_request_loads_it_again(mac, caplog):
    caplog.set_level(logging.INFO, logger="meshembed_node.encoder")
    enc = mac.Encoder(SMALL, preload=False)
    enc.set_room_check(mac.embed_room_ok)
    enc.set_served_models([SMALL, MEDIUM])
    assert SMALL in [m["model_id"] for m in enc.installed_models()], "not offered before the first load"

    vecs, _, sha = enc.encode(["hello"], model_name=SMALL)                 # the first load
    assert len(vecs) == 1 and sha, "the first encode did not answer"
    assert SMALL in enc._cache, "the model was not loaded by the encode"

    released = enc.release_idle(now=time.monotonic() + 100)                 # the idle wait has passed
    assert released is True, "the idle release did not run"
    assert SMALL not in enc._cache, "the model is still resident after the release"
    assert not enc._idle_release_off, "a release was switched off"

    offered = [m["model_id"] for m in enc.installed_models()]
    assert SMALL in offered, f"a released model must stay offered; offered: {offered}"

    vecs2, _, sha2 = enc.encode(["again"], model_name=SMALL)               # the next request loads it again
    assert len(vecs2) == 1 and sha2 == sha, "the reloaded model answered with another sha"
    assert SMALL in enc._cache, "the model was not loaded again"

    text = caplog.text
    assert "encoder.released reason=idle" in text and "heap_trim=False" in text, text[-2000:]
    assert "encoder.release_failed" not in text, text[-2000:]
    assert text.count(f"encoder.lazy_load_ok model={SMALL}") == 2, "the model was not loaded twice"
