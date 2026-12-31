"""Piece b3, the two cures of auditor-3 20:24:02Z, on Linux: (1) the minute is asked in the worker BEFORE the number is taken: a start
that comes too soon waits (its number is not used up, no file opened), starts by itself when the minute is over, and is taken away by
an OFF during the wait; (2) on a wrong sum of the model the cache's record of the file is thrown away, never the file; the block memory
too; a name in m that cannot be removed is logged. The worker is the one of test_win_launch_worker (fakes for the server)."""
import logging
from types import SimpleNamespace

import pytest

from meshembed_node import llm
from meshembed_node import model_blocks
from meshembed_node import win_launch_pieces as PC
from meshembed_node.split_plan_verify import NonceStore
from meshembed_node.win_launch_rate import START_MIN_INTERVAL_S, StartRate
from meshembed_node.win_serve_platform import number_writer
from test_win_launch_worker import NOW, Fake, _Launcher, _settle

pytestmark = pytest.mark.unit


def _plan(pid, nonce, expires=NOW + 3600):
    return {"plan_id": pid, "nonce": nonce, "expires_at": expires, "model": "m1"}


def _rig(tmp_path, f):
    store = NonceStore(tmp_path / "state" / "serve-plan-nonces.json")
    rate = StartRate(str(tmp_path / "state"))
    L = _Launcher(f.start_server, f.end_server, f.server_gone, f.clear, f.clock, f.mono_clock, f.verify, f.look,
                  take_number=number_writer(store, clock=lambda: f.now), start_rate=rate)
    return L, store


def test_a_start_within_the_minute_waits_without_its_number_and_starts_by_itself_when_the_minute_is_over(tmp_path):
    f = Fake()
    f.now = NOW
    L, store = _rig(tmp_path, f)
    L.start(_plan("A", "nA"), True)
    _settle(L, f)
    assert f.started == ["A"]
    L.stop("inference_off")
    _settle(L, f, 40)
    f.now = NOW + 46                                               # 46 s after A's start
    L.start(_plan("B", "nB"), True)
    _settle(L, f, 4)
    assert f.started == ["A"]                                      # B waits
    assert L.shown()["last"]["result"] == "refused:start_rate_limited"
    assert store.seen("nB", NOW + 46) is False                     # B's number is NOT used up
    f.now = NOW + START_MIN_INTERVAL_S                             # the minute is over: no second call is needed
    _settle(L, f, 8)
    assert f.started == ["A", "B"]
    assert store.seen("nB", NOW + START_MIN_INTERVAL_S) is True


def test_an_off_during_the_wait_takes_the_wish_away_and_the_start_never_goes(tmp_path):
    f = Fake()
    f.now = NOW
    L, store = _rig(tmp_path, f)
    L.start(_plan("A", "nA"), True)
    _settle(L, f)
    L.stop("inference_off")
    _settle(L, f, 40)
    f.now = NOW + 46
    L.start(_plan("B", "nB"), True)
    _settle(L, f, 4)
    L.stop("inference_off")                                        # the owner's OFF during the wait
    f.now = NOW + START_MIN_INTERVAL_S + 20
    _settle(L, f, 20)
    assert f.started == ["A"]                                      # B never started
    assert store.seen("nB", NOW + START_MIN_INTERVAL_S + 20) is False


def _cached_model(tmp_path, monkeypatch, payload: bytes, record_sha: str):
    cache = tmp_path / "gguf"
    cache.mkdir()
    monkeypatch.setattr(llm, "CACHE_DIR", cache)
    spec = SimpleNamespace(model_id="meshembed/test-forget", file="test.gguf", sha256=record_sha, size_mb=1,
                           min_ram_gb=1.0, context=2048, note="", url="", blocks_manifest="", blocks_manifest_sha256="")
    path = cache / "test.gguf"
    path.write_bytes(payload)
    return spec, path


def test_forgetting_a_wrong_model_drops_its_record_and_keeps_the_file(tmp_path, monkeypatch):
    import hashlib
    import os
    good = b"the good bytes of the model"
    spec, path = _cached_model(tmp_path, monkeypatch, good, hashlib.sha256(good).hexdigest())
    st = path.stat()
    sidecar = path.with_suffix(path.suffix + ".verified")
    sidecar.write_text(f'{{"sha256": "{spec.sha256}", "size": {st.st_size}, "mtime": {int(st.st_mtime)}}}')
    assert llm._verified_path(spec) == path                       # the record says good
    bad = b"XX" + good[2:]                                         # the same size, the same time: a damaged file
    path.write_bytes(bad)
    os.utime(path, (st.st_atime, st.st_mtime))
    assert llm._verified_path(spec) == path                       # the stale record still says good: the bug
    llm.forget_verified(spec)
    assert not sidecar.exists()                                    # the record is thrown away
    assert path.read_bytes() == bad                               # the file itself stays (the owner may have laid it)
    assert llm._verified_path(spec) is None                       # the next ensure reads it, finds it wrong


def test_forgetting_drops_the_block_memory_of_that_file_only(tmp_path):
    import os
    a, b = tmp_path / "a.gguf", tmp_path / "b.gguf"
    a.write_bytes(b"a")
    b.write_bytes(b"b")
    key_a = (os.path.realpath(a), 1, 1, 1)
    key_b = (os.path.realpath(b), 1, 1, 1)
    model_blocks._VERIFIED[key_a] = (set(), 0)
    model_blocks._VERIFIED[key_b] = (set(), 0)
    try:
        assert model_blocks.forget_path(a) == 1
        assert key_a not in model_blocks._VERIFIED and key_b in model_blocks._VERIFIED
    finally:
        model_blocks._VERIFIED.pop(key_a, None)
        model_blocks._VERIFIED.pop(key_b, None)


def test_a_wrong_name_that_cannot_be_removed_is_logged_by_name_and_the_record_is_still_forgotten(tmp_path, caplog):
    forgotten = []
    with caplog.at_level(logging.WARNING, logger="meshembed.win_launch_pieces"):
        PC._take_wrong_name_out(str(tmp_path / "missing.gguf"), "ab" * 32, forgotten.append)
    assert forgotten == ["ab" * 32]                               # the record goes even when the name could not be taken away
    assert any("could not be removed" in r.getMessage() and "missing.gguf" in r.getMessage() for r in caplog.records)
