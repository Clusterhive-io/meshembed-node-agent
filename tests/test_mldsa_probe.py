"""The ML-DSA probe: one reported field per computer, "can ML-DSA: yes or no" with the library's version,
by an import attempt (auditor bis 2027-01-01, from auditor MAIN 12:45:09Z). Red first."""
import builtins
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

pytestmark = pytest.mark.unit


def test_probe_reports_yes_or_no_and_the_library_version():
    from meshembed_node.mldsa_probe import ml_dsa_capability
    cap = ml_dsa_capability()
    assert set(cap) == {"can_ml_dsa", "cryptography"}
    assert isinstance(cap["can_ml_dsa"], bool)
    assert isinstance(cap["cryptography"], str) and cap["cryptography"]


def test_can_means_one_key_generation_that_worked(monkeypatch):
    # auditor MAIN 13:04:17Z point 2: a library can have the name and refuse the work; so generate one key
    from cryptography.hazmat.primitives.asymmetric import mldsa
    from meshembed_node import mldsa_probe

    def refuse(*a, **k):
        raise RuntimeError("made-up: the library refuses the work")

    mldsa_probe.ml_dsa_capability.cache_clear()     # the reading is kept per start; this test needs a fresh one
    monkeypatch.setattr(mldsa.MLDSA65PrivateKey, "generate", staticmethod(refuse))
    cap = mldsa_probe.ml_dsa_capability()
    mldsa_probe.ml_dsa_capability.cache_clear()
    assert cap["can_ml_dsa"] is False
    assert cap["cryptography"]          # the version is still reported


def test_probe_never_raises_even_if_cryptography_is_absent(monkeypatch):
    from meshembed_node import mldsa_probe
    monkeypatch.setitem(sys.modules, "cryptography", None)
    cap = mldsa_probe.ml_dsa_capability()
    assert cap == {"can_ml_dsa": False, "cryptography": "none"}


def test_the_field_goes_in_the_poll_beside_install_and_not_in_the_registration():
    # the registration form drops unknown fields in silence (main.py NodeSelfRegisterRequest); the poll's hardware_info is stored
    worker = (ROOT / "meshembed_node" / "worker.py").read_text(encoding="utf-8")
    assert 'hw["ml_dsa"]' in worker
    assert abs(worker.index('hw["ml_dsa"]') - worker.index('hw["install"]')) < 800   # beside install
    main = (ROOT / "meshembed_node" / "__main__.py").read_text(encoding="utf-8")
    assert "ml_dsa" not in main


def test_the_reading_is_made_once_per_start_and_remembered(monkeypatch):
    # auditor MAIN 13:11:43Z: a new key at every poll is wasted; reckon once per start
    from cryptography.hazmat.primitives.asymmetric import mldsa
    from meshembed_node import mldsa_probe
    mldsa_probe.ml_dsa_capability.cache_clear()
    calls = []
    real = mldsa.MLDSA65PrivateKey.generate

    def counted(*a, **k):
        calls.append(1)
        return real(*a, **k)

    monkeypatch.setattr(mldsa.MLDSA65PrivateKey, "generate", staticmethod(counted))
    first = mldsa_probe.ml_dsa_capability()
    second = mldsa_probe.ml_dsa_capability()
    mldsa_probe.ml_dsa_capability.cache_clear()
    assert first == second
    assert len(calls) == 1
