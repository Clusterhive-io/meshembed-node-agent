"""B (developer design note 2026-12-23, auditor-3 GO 21:57:00Z): the node gives its embedding model back while idle or
while a split stage runs beside it. Each test fails without its rule.

  B1 no room (a split running) = nothing offered, no lazy load; room again = offered again;
  B2 idle release after the idle time, never while a model is in use;
  B3 the memory release is called (gc, the accelerator release, the heap trim);
  B4 the start loads nothing; the clock starts after the load; two requests for one model load it once.
  4a a released model stays offered from its verified sha.
"""
from __future__ import annotations

import gc
import threading
import time
import weakref

import pytest

from meshembed_node import encoder as E
from meshembed_node import split_handoff as H
from meshembed_node.encoder import Encoder

pytestmark = pytest.mark.unit


class _Model:
    def encode(self, texts, **_kw):
        return [[0.1, 0.2, 0.3] for _ in texts]


@pytest.fixture
def released(monkeypatch):
    """Record every memory release (the accelerator release and the heap trim) without touching the process."""
    calls = []
    monkeypatch.setattr(E, "_free_accelerator_memory", lambda: calls.append("accelerator"))
    monkeypatch.setattr(E, "_malloc_trim", lambda: calls.append("heap") or True)
    return calls


def _enc_with(*names, sha="sha-x") -> Encoder:
    enc = Encoder("default-model", preload=False)
    for n in names:
        enc._cache[n] = (_Model(), sha, time.time())
        enc._sha_by_model[n] = sha
    return enc


# ---- 4a: a released model stays offered ------------------------------------------------------------------------------

def test_a_released_model_stays_offered_without_a_list(released):
    enc = _enc_with("m1")
    assert enc.release_idle(now=time.monotonic() + 10_000, ttl=1) is True
    assert "m1" not in enc._cache                                # the memory is gone
    offered = {o["model_id"]: o["sha"] for o in enc.installed_models()}
    assert offered == {"m1": "sha-x"}                            # and the model is still offered, from its verified sha


def test_a_released_model_stays_offered_with_an_operator_list(released, monkeypatch):
    enc = _enc_with("m1")
    enc._served = ["m1"]
    monkeypatch.setattr(Encoder, "_pin_ids", lambda self: frozenset({"m1"}))
    enc.release_idle(now=time.monotonic() + 10_000, ttl=1)
    assert [o["model_id"] for o in enc.installed_models()] == ["m1"]


# ---- B2: idle release ------------------------------------------------------------------------------------------------

def test_an_idle_model_is_released_after_the_idle_time_and_not_before(released):
    enc = _enc_with("m1")
    enc._last_encode_at = 1000.0
    assert enc.release_idle(now=1000.0 + 299, ttl=300) is False and "m1" in enc._cache
    assert enc.release_idle(now=1000.0 + 300, ttl=300) is True and "m1" not in enc._cache


def test_a_model_in_use_is_never_released(released):
    enc = _enc_with("m1")
    enc._last_encode_at = 0.0
    enc._busy = 1                                                 # an encode is in flight
    assert enc.release_idle(now=10_000.0, ttl=300) is False and "m1" in enc._cache


def test_the_idle_time_zero_keeps_the_model_resident(released):
    enc = _enc_with("m1")
    assert enc.release_idle(now=10_000.0, ttl=0) is False and "m1" in enc._cache


def test_the_idle_time_has_one_constant_and_an_env_override(monkeypatch):
    monkeypatch.delenv("MESHEMBED_EMBED_IDLE_TTL_S", raising=False)
    assert E.embed_idle_ttl_s() == 300.0
    monkeypatch.setenv("MESHEMBED_EMBED_IDLE_TTL_S", "42")
    assert E.embed_idle_ttl_s() == 42.0


# ---- B1: no room --------------------------------------------------------------------------------------------------

def test_no_room_offers_nothing_and_does_not_load(released, monkeypatch):
    monkeypatch.setattr(E, "_HAVE_ST", True)                     # the room question is asked only with the library present
    enc = _enc_with()
    enc._sha_by_model["m1"] = "sha-x"                            # known on disk, not in memory
    enc._size_by_model["m1"] = 1024                              # verified: its size is known
    enc._size_by_model["other-model"] = 1024                     # verified too, so the room question is asked
    enc.set_room_check(lambda name=None, readings=None, size_bytes=None: False)
    assert enc.installed_models() == []                          # nothing that is not in memory is offered
    with pytest.raises(RuntimeError, match="embedding_no_room:other-model"):
        enc.encode(["x"], model_name="other-model")               # a verified model that is not resident is not loaded now


def test_room_again_offers_again(released):
    enc = _enc_with()
    enc._sha_by_model["m1"] = "sha-x"                            # known on disk, not in memory
    enc.set_room_check(lambda name=None, readings=None, size_bytes=None: False)
    assert enc.installed_models() == []
    enc.set_room_check(lambda name=None, readings=None, size_bytes=None: True)
    assert [o["model_id"] for o in enc.installed_models()] == ["m1"]


def test_an_unreadable_room_signal_is_no_room(released):
    enc = _enc_with()
    enc.set_room_check(lambda name=None, readings=None, size_bytes=None: (_ for _ in ()).throw(OSError("unreadable")))
    assert enc.room("m1") is False                               # not in memory: no room, fail closed


# ---- release for a split (4d) ----------------------------------------------------------------------------------------

def test_release_for_split_drops_every_model_before_the_hand_off(released):
    enc = _enc_with("m1", "m2")
    names = enc.release_for_split(wait_s=0.1)
    assert sorted(names) == ["m1", "m2"] and enc._cache == {}
    assert "accelerator" in released and "heap" in released       # B3: the memory release ran


def test_release_for_split_waits_for_an_encode_in_flight_then_gives_up(released):
    enc = _enc_with("m1")
    enc._busy = 1                                                 # never finishes in this test
    assert enc.release_for_split(wait_s=0.1) == []                # bounded: nothing released, the caller goes on
    assert "m1" in enc._cache


# ---- B4: the start loads nothing; the clock starts after the load; one load per model in flight ---------------------

def test_the_start_loads_nothing_it_only_verifies_the_default_on_disk(monkeypatch):
    enc = Encoder("default-model", preload=False)
    verified, loaded = [], []
    monkeypatch.setattr(enc, "_ensure_on_disk", lambda name: verified.append(name))
    monkeypatch.setattr(enc, "_load_unlocked", lambda name, eager: loaded.append(name) or (None, ""))
    enc.ensure_default_loaded()
    assert verified == ["default-model"] and loaded == []


def test_the_encode_clock_starts_after_the_load(released, monkeypatch):
    enc = Encoder("m1", preload=False)

    def slow_load(name):
        time.sleep(0.3)                                           # the load
        enc._cache[name] = (_Model(), "sha-x", time.time())
        return enc._cache[name][0], "sha-x"

    monkeypatch.setattr(enc, "_get_or_load", slow_load)
    _vecs, elapsed, _sha = enc.encode(["x"], model_name="m1")
    assert elapsed < 0.2                                          # the 0.3 s load is not in the encode time


def test_two_requests_for_one_model_load_it_once(monkeypatch):
    enc = Encoder("m1", preload=False)
    loads = []

    def slow_unlocked(name, eager):
        loads.append(name)
        time.sleep(0.2)
        enc._cache[name] = (_Model(), "sha-x", time.time())
        return enc._cache[name][0], "sha-x"

    monkeypatch.setattr(enc, "_load_unlocked", slow_unlocked)
    threads = [threading.Thread(target=enc._ensure_loaded, args=("m1", False)) for _ in range(2)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    assert loads == ["m1"]


# ---- the split predicate: a split is not the standing overlay --------------------------------------------------------

@pytest.mark.parametrize("applied, running", [
    ({}, False),
    ({"plan_id": "sp-probe-1", "kind": "overlay", "expires_at": 10**12}, False),      # the standing overlay: not a split
    ({"plan_id": "sp-probe-2", "kind": "probe", "expires_at": 10**12}, False),        # the probe loads no model
    ({"plan_id": "sp-lan-1", "kind": "lanprobe", "expires_at": 10**12}, False),       # the lanprobe loads no model
    ({"plan_id": "sp-serve-1", "kind": "serve", "expires_at": 10**12}, True),
    ({"plan_id": "sp-batch-1", "kind": "primary", "expires_at": 10**12}, True),
    ({"plan_id": "sp-old", "kind": "serve", "expires_at": 1}, False),                 # expired
    ({"plan_id": "sp-0392", "expires_at": 10**12}, True),                             # 0.3.92's launcher: no kind, live
    ({"plan_id": "sp-0392-old", "expires_at": 1}, False),                             # 0.3.92's launcher: no kind, expired
])
def test_split_running_counts_split_plans_and_not_the_overlay(monkeypatch, applied, running):
    monkeypatch.setattr(H, "_root_record", lambda sd, name: applied)
    assert H.split_running(now=1000.0) is running


# ---- B1 (auditor-3 22:09:37Z): room is MEMORY, not a split flag -------------------------------------------------------

@pytest.mark.parametrize("readings, need_mib, ok", [
    ((9000.0, 1000.0, 2000.0), 4000.0, True),           # a split runs, memory enough
    ((9000.0, 1000.0, 6000.0), 4000.0, False),          # a split runs, too little
    ((5000.0, 1000.0, 0.0), 4500.0, False),             # no split, too little (a small machine under pressure)
    ((9000.0, 1000.0, 0.0), 4000.0, True),              # no split, enough
])
def test_room_is_memory_with_or_without_a_split(readings, need_mib, ok):
    assert E.embed_room_ok("m1", readings=readings, size_bytes=need_mib * E.MIB / E.EMBED_RAM_FACTOR) is ok


def test_no_readings_or_no_size_is_no_room():
    assert E.embed_room_ok("m1", readings=None, size_bytes=1) is False
    assert E.embed_room_ok("m1", readings=(9000.0, 1000.0, 0.0), size_bytes=None) is False


def test_an_unreadable_split_headroom_is_no_room(monkeypatch):
    from meshembed_node import membudget
    monkeypatch.setattr(membudget, "available_mb", lambda *a, **k: 9000)
    monkeypatch.setattr("meshembed_node.llm.ram_reserve_gb", lambda: 1.0)
    monkeypatch.setattr(H, "split_running", lambda *a, **k: True)
    monkeypatch.setattr(E, "_split_headroom_mb", lambda: None)
    assert E.embed_readings() is None                             # the readings are incomplete: no room, fail closed


def test_the_factor_is_a_number_and_never_none():
    assert isinstance(E.EMBED_RAM_FACTOR, (int, float)) and E.EMBED_RAM_FACTOR >= 1.0


def test_the_size_is_taken_once_when_the_files_are_verified(tmp_path, monkeypatch):
    from meshembed_node import embed_pins as P
    (tmp_path / "a.safetensors").write_bytes(b"x" * 1000)
    (tmp_path / "b.json").write_bytes(b"y" * 24)
    monkeypatch.setattr(P, "prepare", lambda name: str(tmp_path))
    monkeypatch.setattr(P, "weights_sha", lambda name: "sha-x")
    monkeypatch.setattr(E, "_HAVE_ST", True)
    enc = _enc_with()
    enc._sha_by_model.clear()
    enc._ensure_on_disk("m1")
    assert enc._size_by_model["m1"] == 1024


def test_installed_models_reads_the_room_once_and_verifies_nothing(released, monkeypatch):
    from meshembed_node import embed_pins as P
    verifications = []
    monkeypatch.setattr(P, "prepare", lambda name: verifications.append(name) or "/nonexistent")
    calls = []
    monkeypatch.setattr(E, "embed_readings", lambda: calls.append(1) or (9000.0, 1000.0, 0.0))
    enc = _enc_with()
    enc._sha_by_model["m1"] = "sha-x"
    enc._size_by_model["m1"] = 1000
    enc._sha_by_model["m2"] = "sha-y"
    enc._size_by_model["m2"] = 1000
    for _ in range(10):
        enc.installed_models()
    assert len(calls) == 10                                       # once per poll, never per model
    assert verifications == []                                    # and the poll verifies nothing


# ---- B4d: the models are released for a split plan, directly before the request is written -------------------------

def _plan(kind):
    return {"plan_id": "sp-1", "kind": kind, "expires_at": 10**12}


@pytest.mark.parametrize("kind, released_before_write", [("serve", True), ("primary", True), ("twin", True),
                                                          ("probe", False), ("lanprobe", False), ("overlay", False)])
def test_the_release_comes_directly_before_the_request_for_a_split_plan_only(kind, released_before_write, monkeypatch,
                                                                              tmp_path):
    order = []
    monkeypatch.setattr(H, "enabled", lambda: True)
    monkeypatch.setattr(H.V, "verify_plan", lambda env, node, now=None, nonces=None, trusted=None: _plan(kind))
    monkeypatch.setattr(H, "_launcher_applied", lambda sd, now: None)
    monkeypatch.setattr(H, "_write_request", lambda path, env: order.append("write") or True)
    monkeypatch.setattr(H, "_remember_serve", lambda body: None)
    monkeypatch.setattr(H, "touch_keep", lambda *a, **k: True)
    H._HANDLED.clear()
    pid = H.handoff([{"plan": {"plan_id": "sp-1", "kind": kind}}], "node", path=tmp_path / "req", now=1000.0,
                    before_request=lambda body: order.append("release"))
    assert pid == "sp-1"
    assert order == (["release", "write"] if released_before_write else ["write"])
    H._HANDLED.clear()


def test_a_resident_model_is_offered_whatever_the_memory(released):
    enc = _enc_with("m1")
    enc.set_room_check(lambda name=None, readings=None, size_bytes=None: False)                   # no room for anything new
    assert enc.room("m1") is True                                 # resident: needs nothing
    assert [o["model_id"] for o in enc.installed_models()] == ["m1"]


# ---- B-a: a release that timed out runs when the last encode ends -------------------------------------------------

def test_a_pending_release_runs_when_the_last_encode_ends(released, monkeypatch):
    enc = _enc_with("m1")
    enc._busy = 1
    assert enc.release_for_split(wait_s=0.05) == []               # the encode in flight is not waited for beyond the bound
    assert enc._release_pending is True and "m1" in enc._cache
    enc._busy = 0
    monkeypatch.setattr(enc, "_encode_one", lambda name, texts: ([], 0.0, ""))
    enc.encode(["x"], model_name="m1")
    assert enc._cache == {} and enc._release_pending is False


# ---- c: the embedding load time is kept for load_ms -----------------------------------------------------------------

def test_the_embedding_load_time_is_kept_for_load_ms(released, monkeypatch):
    enc = Encoder("m1", preload=False)
    enc.set_room_check(lambda name=None, readings=None, size_bytes=None: True)

    def slow_load(name):
        time.sleep(0.3)
        return _Model(), "sha-x"

    monkeypatch.setattr(enc, "_get_or_load", slow_load)
    enc.encode(["x"], model_name="m1")
    assert E.last_encode_load_seconds() >= 0.25


# ---- d: the attributes sit below the docstring ----------------------------------------------------------------------

def test_the_class_docstring_is_still_the_docstring():
    assert Encoder.__doc__ and Encoder.__doc__.startswith("Multimodel encoder")


# ---- the model card's back link (auditor-3 22:17:52Z): the model is really gone after each way out --------------------

_HOLD: list = []      # stands in for the library's own reference to the card (the part below Python that we do not see)


class _Card:
    def __init__(self):
        self.model = None


class _LinkedModel(_Model):
    """A model whose card points back at it, and whose card is held from outside (as in the library)."""
    def __init__(self):
        self.model_card_data = _Card()
        self.model_card_data.model = self
        _HOLD.append(self.model_card_data)


def _dead_after(drop) -> bool:
    st = _LinkedModel()
    ref = weakref.ref(st)
    drop(st)
    del st
    gc.collect()
    return ref() is None


def test_idle_release_frees_the_model(released):
    def drop(st):
        enc = _enc_with()
        enc._cache["m1"] = (st, "sha-x", time.time())
        enc._last_encode_at = 0.0
        enc.release_idle(now=10_000.0, ttl=1)
    assert _dead_after(drop)


def test_split_release_frees_the_model(released):
    def drop(st):
        enc = _enc_with()
        enc._cache["m1"] = (st, "sha-x", time.time())
        enc.release_for_split(wait_s=0.1)
    assert _dead_after(drop)


def test_out_of_memory_eviction_frees_the_model(released):
    def drop(st):
        enc = _enc_with()
        enc._cache["m1"] = (st, "sha-x", time.time())
        enc._cache["keep"] = (_Model(), "sha-k", time.time())
        enc._evict_all_except("keep")
    assert _dead_after(drop)


def test_the_owner_list_change_frees_the_model(released, monkeypatch):
    def drop(st):
        enc = _enc_with()
        enc._cache["m1"] = (st, "sha-x", time.time())
        monkeypatch.setattr(enc, "_ensure_on_disk", lambda name: None)
        enc.set_served_models(["keep"])
    assert _dead_after(drop)


def test_the_lru_eviction_when_a_new_model_loads_frees_the_old_one(released, monkeypatch):
    import meshembed_node.embed_pins as P
    monkeypatch.setattr(P, "prepare", lambda name: "/nonexistent-local-dir")
    monkeypatch.setattr(E, "_HAVE_ST", True)
    monkeypatch.setattr(E, "_ST", lambda *a, **k: _Model())
    monkeypatch.setattr(E, "_apply_precision", lambda st, name: st)
    monkeypatch.setattr(E, "_compute_model_sha", lambda st, name: "sha-new")

    def drop(st):
        enc = _enc_with()
        enc._cache_size = 1
        enc._cache["old"] = (st, "sha-o", time.time())
        enc._load_unlocked("new", eager=True)
    assert _dead_after(drop)


# ---- the release's self-check (auditor-3 22:19:41Z, point 3) -------------------------------------------------------------

_HOLD_MODEL: list = []   # something outside the encoder still holds the model itself (a leak we must notice)


def test_a_model_that_survives_the_release_is_one_warning_and_no_further_idle_release(released, caplog):
    enc = _enc_with()
    held = _Model()
    _HOLD_MODEL.append(held)                                      # alive after the release: the self-check finds it
    enc._cache["m1"] = (held, "sha-x", time.time())
    enc._last_encode_at = 0.0
    held = None
    with caplog.at_level("WARNING"):
        assert enc.release_idle(now=10_000.0, ttl=1) is True
    assert any("encoder.release_failed" in r.getMessage() and "m1" in r.getMessage() for r in caplog.records)
    enc._cache["m2"] = (_Model(), "sha-y", time.time())
    enc._last_encode_at = 0.0
    assert enc.release_idle(now=20_000.0, ttl=1) is False         # the idle release is off for this process
    assert "m2" in enc._cache


def test_a_model_that_is_freed_gives_no_warning(released, caplog):
    enc = _enc_with()
    enc._cache["m1"] = (_Model(), "sha-x", time.time())
    enc._last_encode_at = 0.0
    with caplog.at_level("WARNING"):
        enc.release_idle(now=10_000.0, ttl=1)
    assert not any("encoder.release_failed" in r.getMessage() for r in caplog.records)
    assert enc._idle_release_off is False


# ---- auditor-3 22:26:29Z: a model not verified yet is verified first; the test path is unchanged ----------------------

def test_an_unverified_pinned_model_is_verified_then_loaded_and_answered(released, monkeypatch):
    monkeypatch.setattr(E, "_HAVE_ST", True)
    monkeypatch.setattr(E, "embed_readings", lambda: (9000.0, 1000.0, 0.0))
    monkeypatch.delenv("MESHEMBED_TEST_HASH_EMBED", raising=False)
    enc = _enc_with()
    def verify(name):
        enc._size_by_model[name] = 1024
        enc._sha_by_model[name] = "sha-x"
    monkeypatch.setattr(enc, "_ensure_on_disk", verify)
    monkeypatch.setattr(enc, "_load_unlocked", lambda name, eager: (_Model(), "sha-x"))
    vecs, _elapsed, sha = enc.encode(["x"], model_name="m-new")
    assert len(vecs) == 1 and sha == "sha-x"


def test_a_model_that_cannot_be_verified_fails_with_its_own_cause_not_no_room(released, monkeypatch):
    monkeypatch.setattr(E, "_HAVE_ST", True)
    monkeypatch.setattr(E, "embed_readings", lambda: (9000.0, 1000.0, 0.0))
    monkeypatch.delenv("MESHEMBED_TEST_HASH_EMBED", raising=False)
    enc = _enc_with()
    monkeypatch.setattr(enc, "_ensure_on_disk", lambda name: None)          # cannot be verified: no size
    monkeypatch.setattr(enc, "_load_unlocked", lambda name, eager: (None, ""))
    with pytest.raises(RuntimeError, match="model_load_failed:m-bad"):
        enc.encode(["x"], model_name="m-bad")


def test_the_test_hash_path_goes_on_with_the_real_room_check_installed(released, monkeypatch):
    monkeypatch.setenv("MESHEMBED_TEST_HASH_EMBED", "1")
    monkeypatch.setattr(E, "_HAVE_ST", True)
    monkeypatch.setattr(E, "embed_readings", lambda: None)                  # no readings at all
    enc = _enc_with()
    enc.set_room_check(E.embed_room_ok)                                     # the real check, as the worker installs it
    monkeypatch.setattr(enc, "_get_or_load", lambda name: (None, ""))
    vecs, _elapsed, sha = enc.encode(["hello"], model_name="m-hash")
    assert len(vecs) == 1 and sha == ""                                     # deterministic noise, as before


def test_unreadable_readings_are_read_once_per_poll_not_once_per_model(released, monkeypatch):
    calls = []
    monkeypatch.setattr(E, "embed_readings", lambda: calls.append(1))      # returns None: read and failed
    enc = _enc_with()
    for n in ("m-a", "m-b", "m-c"):
        enc._sha_by_model[n] = "sha"
        enc._size_by_model[n] = 1000
    enc.installed_models()
    assert len(calls) == 1


def test_a_model_outside_the_owners_list_is_refused_before_any_download(released, monkeypatch):
    monkeypatch.setattr(E, "_HAVE_ST", True)
    monkeypatch.delenv("MESHEMBED_TEST_HASH_EMBED", raising=False)
    enc = _enc_with()
    enc._pinned = {"allowed-model"}                                        # the owner's list does not have m-outside
    downloads = []                                                          # recorded, not raised: _encode_one swallows errors
    monkeypatch.setattr(enc, "_ensure_on_disk", lambda name: downloads.append(name))
    with pytest.raises(RuntimeError, match="model_load_failed:m-outside"):
        enc.encode(["x"], model_name="m-outside")
    assert downloads == []                                                  # no download was attempted


# ---- the room switch (auditor-3 23:29:59Z): MESHEMBED_EMBED_ROOM_CHECK=0, and one log line per change -------------

def _no_room_check(name=None, readings=None, size_bytes=None):
    return False


def test_switch_off_offers_and_loads_with_no_memory_reading(released, monkeypatch):
    monkeypatch.setattr(E, "_HAVE_ST", True)
    monkeypatch.setenv("MESHEMBED_EMBED_ROOM_CHECK", "0")

    def _boom(*_a, **_k):
        raise AssertionError("the switch is off: no memory reading and no room question")

    monkeypatch.setattr(E, "embed_readings", _boom)
    enc = _enc_with()
    enc.set_room_check(_boom)                                    # would fail if asked
    enc._sha_by_model["m1"] = "sha-x"                            # released, known on disk
    enc._size_by_model["m1"] = 10 ** 12                          # far more than any machine has
    assert [o["model_id"] for o in enc.installed_models()] == ["m1"]
    assert enc.room("m1") is True
    assert enc.room("any-other") is True
    loaded = []
    monkeypatch.setattr(enc, "_get_or_load", lambda name: loaded.append(name) or (_Model(), "sha-x"))
    enc._encode_one("m1", ["x"])                                 # the load path runs with the switch off
    assert loaded == ["m1"]                                      # it was loaded, with no room question


def test_ten_polls_without_room_log_one_line(released, monkeypatch, caplog):
    monkeypatch.setattr(E, "_HAVE_ST", True)
    monkeypatch.setattr(E, "embed_readings", lambda: (100.0, 1024.0, 0.0))
    enc = _enc_with()
    enc.set_room_check(_no_room_check)
    enc._sha_by_model["m1"] = "sha-x"
    enc._size_by_model["m1"] = 500 * 1024 * 1024
    with caplog.at_level("WARNING", logger=E.log.name):
        for _ in range(10):
            assert enc.installed_models() == []
    lines = [r.getMessage() for r in caplog.records if "encoder.no_room" in r.getMessage()]
    assert len(lines) == 1
    assert "models=m1:500.0" in lines[0] and "available_mb=100.0" in lines[0] and "reserve_mb=1024.0" in lines[0]
    assert "split_mb=0.0" in lines[0] and "need_mb" not in lines[0]


def test_room_again_logs_one_line(released, monkeypatch, caplog):
    monkeypatch.setattr(E, "_HAVE_ST", True)
    monkeypatch.setattr(E, "embed_readings", lambda: (100.0, 1024.0, 0.0))
    enc = _enc_with()
    enc._sha_by_model["m1"] = "sha-x"
    enc._size_by_model["m1"] = 1024
    enc.set_room_check(_no_room_check)
    with caplog.at_level("WARNING", logger=E.log.name):
        enc.installed_models()                                   # no room: one no_room line
        enc.set_room_check(lambda name=None, readings=None, size_bytes=None: True)
        for _ in range(5):
            assert [o["model_id"] for o in enc.installed_models()] == ["m1"]
    msgs = [r.getMessage() for r in caplog.records]
    assert len([m for m in msgs if "encoder.room_again" in m]) == 1
    assert len([m for m in msgs if "encoder.no_room" in m]) == 1
    assert any("encoder.room_again models=m1" in m for m in msgs)


def test_a_model_not_verified_yet_is_not_offered_and_logs_nothing(released, monkeypatch, caplog):
    monkeypatch.setattr(E, "_HAVE_ST", True)
    monkeypatch.setattr(E, "embed_readings", lambda: (100.0, 1024.0, 0.0))
    enc = _enc_with()
    enc._sha_by_model["m1"] = "sha-x"                            # on the list, no size yet (not verified)
    enc.set_room_check(_no_room_check)
    with caplog.at_level("WARNING", logger=E.log.name):
        for _ in range(3):
            assert enc.installed_models() == []
    assert not [r for r in caplog.records if "encoder.no_room" in r.getMessage()]
    enc._size_by_model["m1"] = 1024
    enc.set_room_check(lambda name=None, readings=None, size_bytes=None: True)
    with caplog.at_level("WARNING", logger=E.log.name):
        assert [o["model_id"] for o in enc.installed_models()] == ["m1"]
    assert not [r for r in caplog.records if "encoder.room_again" in r.getMessage()]


def test_each_model_gets_its_own_figure_and_only_the_one_without_room_is_logged(released, monkeypatch, caplog):
    monkeypatch.setattr(E, "_HAVE_ST", True)
    monkeypatch.setattr(E, "embed_readings", lambda: (700.0, 0.0, 0.0))
    enc = _enc_with()
    enc._sha_by_model.update({"fits": "sha-a", "big": "sha-b"})
    enc._size_by_model.update({"fits": 500 * 1024 * 1024, "big": 2200 * 1024 * 1024})
    enc.set_room_check(lambda name=None, readings=None, size_bytes=None:
                       size_bytes is not None and readings[0] - readings[1] - readings[2] >= size_bytes / E.MIB)
    with caplog.at_level("WARNING", logger=E.log.name):
        assert [o["model_id"] for o in enc.installed_models()] == ["fits"]
    lines = [r.getMessage() for r in caplog.records if "encoder.no_room" in r.getMessage()]
    assert len(lines) == 1
    assert "models=big:2200.0" in lines[0] and "fits" not in lines[0]


def test_a_model_gone_from_the_list_is_not_reported_as_room_again(released, monkeypatch, caplog):
    monkeypatch.setattr(E, "_HAVE_ST", True)
    monkeypatch.setattr(E, "embed_readings", lambda: (100.0, 1024.0, 0.0))
    enc = _enc_with()
    enc._sha_by_model["m1"] = "sha-x"
    enc._size_by_model["m1"] = 1024
    enc.set_room_check(_no_room_check)
    with caplog.at_level("WARNING", logger=E.log.name):
        enc.installed_models()                                   # m1 without room: one line
        enc._served = []                                         # the owner takes m1 off the list
        enc.set_room_check(lambda name=None, readings=None, size_bytes=None: True)
        enc.installed_models()
    assert not [r for r in caplog.records if "encoder.room_again" in r.getMessage()]
