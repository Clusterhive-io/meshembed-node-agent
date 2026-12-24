"""C.1 hook: the inventory carries the self-report when the cache has one; a cache that raises leaves it as it was."""
import pytest

from meshembed_node import worker

pytestmark = pytest.mark.unit


def test_inventory_carries_the_self_report_when_the_cache_has_one(monkeypatch):
    monkeypatch.setattr(worker, "_self_report_block", lambda: {"swappiness": 60})
    hw = worker._hardware_info()
    assert hw["self_report"] == {"swappiness": 60}


def test_a_failing_cache_leaves_the_inventory_as_it_was(monkeypatch):
    monkeypatch.setattr(worker, "_self_report_block", lambda: {"swappiness": 60})
    with_block = worker._hardware_info()
    def boom():
        raise RuntimeError("reader broke")
    monkeypatch.setattr(worker, "_self_report_block", boom)
    without = worker._hardware_info()
    assert "self_report" not in without
    assert set(without) == set(with_block) - {"self_report"}


def test_an_empty_cache_adds_no_key(monkeypatch):
    monkeypatch.setattr(worker, "_self_report_block", lambda: {})
    assert "self_report" not in worker._hardware_info()
