"""OWNER-MEM point 1 (auditor-3 18:35:58Z, developer 2026-12-26): at level 1 an idle batch model goes at once, whatever its
idle time; a batch model in use (its runner's lock held) is skipped and asked again at the next read; nothing breaks when no
runner is bound."""
import threading

import pytest

from meshembed_node import llm
from meshembed_node import owner_memory_duty as omd

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _reset():
    def clear():
        with omd._lock:
            omd._state.update({"acting": False, "rule": None, "rule_reserve": None, "last_pswpout": None, "run": 0})
        omd._level2["on"] = False
        omd._bound["duty"] = None
        omd._bound["encoder"] = None
        omd._bound["llm"] = None
        llm._LOADED = None
        llm.set_owner_room_gate(None)
        from meshembed_node import own_load
        with own_load._OWN_LOAD_LOCK:
            own_load._OWN_LOAD.update({"n": 0, "since": None})
    clear()
    yield
    clear()


def _loaded_runner(model_id="batch-model-test"):
    r = llm.LlamaRunner()
    r._model = object()                       # resident, nothing running
    r._loaded_id = model_id
    llm._LOADED = (model_id, 1.0)
    return r


def _hold_lock(runner):
    """Another thread holds the runner's lock, as a generation does."""
    ready, done = threading.Event(), threading.Event()

    def run():
        with runner._lock:
            ready.set()
            done.wait(5)

    th = threading.Thread(target=run, daemon=True)
    th.start()
    assert ready.wait(5)
    return done, th


def _r(t, avail, pressure=None, swap=False):
    return omd.read_once(t, lambda: (avail, pressure, swap), None)


def test_an_idle_batch_model_is_given_back_at_once_whatever_its_idle_time():
    r = _loaded_runner()
    omd.bind_llm(lambda: r)
    assert r.holds_model() is True
    assert omd.release_for_owner() is True
    assert r.holds_model() is False
    assert llm._LOADED is None, "the module's record of the resident model is cleared too"


def test_a_batch_model_in_use_is_skipped_and_nothing_is_lost():
    r = _loaded_runner()
    omd.bind_llm(lambda: r)
    done, th = _hold_lock(r)                  # a generation is running
    try:
        assert omd.release_for_owner() is False
        assert r.holds_model() is True, "a model in use is never taken away"
    finally:
        done.set()
        th.join(5)
    assert omd.release_for_owner() is True, "the next read asks again and gets it once the runner is free"
    assert r.holds_model() is False


def test_no_runner_bound_is_not_an_error():
    omd.bind_llm(lambda: None)                # the worker has not made a runner yet
    assert omd.release_for_owner() is False
    omd.bind_llm(None)
    assert omd.release_for_owner() is False


def test_an_act_gives_the_idle_batch_model_back_on_its_first_read_of_pressure():
    r = _loaded_runner()
    omd.bind_llm(lambda: r)
    _r(0.0, 700.0, 12.0, True)
    _r(5.0, 700.0, 12.0, True)
    assert omd.acting() is False
    _r(10.0, 700.0, 12.0, True)               # the third read: the act
    assert omd.acting() is True
    assert r.holds_model() is False, "level 1 takes the batch model at the act"


def test_a_batch_model_load_is_counted_as_our_load_and_always_ends(monkeypatch):
    """auditor-3 20:32:08Z, point 1: the batch model's load is our own, counted while it runs, on every path."""
    from meshembed_node import own_load
    seen = {}

    def inner_ok(self, spec):
        seen["n"] = own_load._OWN_LOAD["n"]
        return "loaded"

    monkeypatch.setattr(llm.LlamaRunner, "_load_inner", inner_ok)
    assert llm.LlamaRunner()._load(None) == "loaded"
    assert seen["n"] == 1, "counted while the load runs"
    assert own_load._OWN_LOAD["n"] == 0, "ended after it"

    def inner_fail(self, spec):
        raise RuntimeError("the weights do not read")

    monkeypatch.setattr(llm.LlamaRunner, "_load_inner", inner_fail)
    with pytest.raises(RuntimeError):
        llm.LlamaRunner()._load(None)
    assert own_load._OWN_LOAD["n"] == 0, "a failed load still ends its count"


def _spec(model_id, min_ram_gb=2.0):
    from types import SimpleNamespace
    return SimpleNamespace(model_id=model_id, sha256="sha-" + model_id, min_ram_gb=min_ram_gb)


def test_during_the_act_a_batch_model_that_is_not_resident_is_not_loaded(monkeypatch):
    """auditor-3 20:36:29Z, point 2: the act on, memory 2,000 MB over the reserve and a non-resident model: no load; the
    resident model keeps its piece; the return opens the load again."""
    monkeypatch.setattr(llm, "_usable_ram_gb", lambda: 100.0)
    monkeypatch.setattr(llm, "ram_reserve_gb", lambda: 0.0)
    llm._LOADED = ("resident-model", 1.0)
    llm.set_owner_room_gate(lambda: False)           # the act lasts
    assert llm.fits_now(_spec("other-model")) is False, "no load of a model that is not resident during the act"
    assert llm.fits_now(_spec("resident-model")) is True, "the resident model keeps serving the piece in hand"
    llm.set_owner_room_gate(lambda: True)            # the return
    assert llm.fits_now(_spec("other-model")) is True, "after the return the model is loadable again"


def test_during_the_act_only_the_resident_batch_model_is_offered(monkeypatch):
    from types import SimpleNamespace
    monkeypatch.setattr(llm, "servable_models", lambda *a, **k: [
        SimpleNamespace(model_id="resident-model", sha256="sha-r", min_ram_gb=2.0),
        SimpleNamespace(model_id="other-model", sha256="sha-o", min_ram_gb=2.0),
    ])
    llm._LOADED = ("resident-model", 1.0)
    llm.set_owner_room_gate(lambda: False)
    ids = [e["model_id"] for e in llm.installed_llm_models()]
    assert ids == ["resident-model"], "during the act a model that is not resident is not offered"
    llm.set_owner_room_gate(lambda: True)
    ids = [e["model_id"] for e in llm.installed_llm_models()]
    assert ids == ["resident-model", "other-model"], "after the return both are offered again"
