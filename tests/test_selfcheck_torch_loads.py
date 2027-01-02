"""The installer's self-check must really load torch (developer2, 2026-12-31; auditor MAIN 19:16:00Z point 1).

A fresh Windows 11 has torch laid down but no Microsoft Visual C++ runtime: `import torch` fails, and the old self-check
said "ok" because it imported only our own modules. A computer that cannot load torch must not register.
Tests first: each of these fails on master, where torch_problem() does not exist.
"""
from __future__ import annotations

import sys
import types

import pytest

from meshembed_node import selfcheck as SC

pytestmark = pytest.mark.unit


def test_torch_that_cannot_be_imported_is_a_problem(monkeypatch):
    def _boom(*_a, **_k):
        raise OSError("[WinError 126] The specified module could not be found: torch\\lib\\c10.dll")
    stub = types.ModuleType("torch")
    monkeypatch.setitem(sys.modules, "torch", None)   # `import torch` raises ImportError at once
    assert SC.torch_problem() == "torch_not_loadable"
    del stub, _boom


def test_torch_whose_native_library_fails_is_a_problem(monkeypatch):
    # the import itself raises OSError, as with a missing vcruntime140.dll
    import builtins
    real_import = builtins.__import__

    def _fail_torch(name, *a, **k):
        if name == "torch":
            raise OSError("vcruntime140.dll not found")
        return real_import(name, *a, **k)
    monkeypatch.setattr(builtins, "__import__", _fail_torch)
    assert SC.torch_problem() == "torch_not_loadable"


def test_torch_that_imports_but_cannot_compute_is_a_problem(monkeypatch):
    stub = types.ModuleType("torch")

    def _sum(*_a, **_k):
        raise RuntimeError("native kernel failed")
    stub.tensor = _sum
    monkeypatch.setitem(sys.modules, "torch", stub)
    assert SC.torch_problem() == "torch_not_loadable"


def test_torch_that_loads_and_computes_is_no_problem(monkeypatch):
    stub = types.ModuleType("torch")

    class _T:
        def __init__(self, values):
            self.values = values

        def sum(self):
            return _Scalar(sum(self.values))

    class _Scalar:
        def __init__(self, v):
            self.v = v

        def item(self):
            return self.v
    stub.tensor = lambda values: _T(values)
    monkeypatch.setitem(sys.modules, "torch", stub)
    assert SC.torch_problem() is None


def test_the_closed_word_never_carries_the_exception_text(monkeypatch):
    monkeypatch.setitem(sys.modules, "torch", None)
    problem = SC.torch_problem()
    assert problem == "torch_not_loadable"
    assert "vcruntime" not in problem and "WinError" not in problem
