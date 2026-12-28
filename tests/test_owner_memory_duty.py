"""OWNER-MEM loop part, step 1 (developer, 2026-12-26; auditor-3 14:03:12Z, point 3): the reader's state, the gate word,
the log lines, and a failed read that does not end the loop. A FALSE READER stands in for the memory (no /proc needed)."""
import logging

import pytest

from meshembed_node import owner_memory_duty as omd
from meshembed_node import worker

pytestmark = pytest.mark.unit
MIB = 1.0


@pytest.fixture(autouse=True)
def _fresh_state():
    with omd._lock:
        omd._state.update({"acting": False, "rule": None, "rule_reserve": None, "last_pswpout": None})
    yield
    with omd._lock:
        omd._state.update({"acting": False, "rule": None, "rule_reserve": None, "last_pswpout": None})


def _false_reader(seq):
    """A reader that returns the next (available, pressure, swap_out) of seq, then the last one again."""
    items = list(seq)

    def read():
        return items.pop(0) if len(items) > 1 else items[0]
    return read


def _run(reader, start, end, step, reserve_gb=4):
    out = []
    t = start
    while t <= end:
        res = omd.read_once(t, reader, reserve_gb)
        if res is not None:
            out.append((t, res))
        t += step
    return out


def test_a_read_under_half_the_reserve_turns_the_gate_to_owner_memory_and_back(caplog):
    caplog.set_level(logging.WARNING, logger="meshembed_node.owner_memory_duty")
    reader = _false_reader([(1000.0, None, False), (1000.0, None, False)] + [(6000.0, None, False)] * 200)   # 4 GiB reserve
    assert omd.read_once(0.0, reader, 4) == "act"                    # level 1: no gate word yet
    assert omd.acting() is True
    assert omd.read_once(5.0, reader, 4) is None                     # level 2: under three quarters on the next read
    assert worker._gate_reason(None) == "owner_memory", "the gate says owner_memory at level 2"
    assert any("owner_memory.act" in r.getMessage() for r in caplog.records)
    got = _run(reader, 5.0, 700.0, 5.0)
    assert got and got[0][1] == "return", got
    assert omd.acting() is False
    assert worker._gate_reason(None) != "owner_memory"
    assert any("owner_memory.return" in r.getMessage() for r in caplog.records)


def test_no_pressure_is_read_and_the_act_still_comes_from_the_line():
    reader = _false_reader([(1000.0, None, False)] * 3)
    assert omd.read_once(0.0, reader, 4) == "act"


def test_a_failed_read_is_a_line_and_the_loop_goes_on(caplog):
    caplog.set_level(logging.ERROR, logger="meshembed_node.owner_memory_duty")

    def broken():
        raise OSError("simulated: memory not readable")

    assert omd.read_once(0.0, broken, 4) is None
    assert omd.acting() is False
    assert any("owner_memory.reader_failed OSError" in r.getMessage() for r in caplog.records)
    # the next good read still works: the thread did not end
    assert omd.read_once(5.0, _false_reader([(1000.0, None, False)]), 4) == "act"


def test_the_loop_stops_when_told_to_stop(monkeypatch):
    import threading
    calls = []
    stop = threading.Event()

    def reader():
        calls.append(1)
        stop.set()                                         # the first read asks for the stop
        return (6000.0, None, False)

    omd.loop(stop, lambda: 4, reader=reader, clock=lambda: 0.0)
    assert calls == [1]


def test_the_pswpout_counter_is_read_from_a_file(tmp_path):
    f = tmp_path / "vmstat"
    f.write_text("nr_free 5\npswpout 42\npswpin 1\n", encoding="ascii")
    assert omd._pswpout(f) == 42
    assert omd._pswpout(tmp_path / "missing") is None


# --- step 2: the embedding models go on an act; the need is the smallest model (developer, 2026-12-26) ---
import threading as _th

from meshembed_node import encoder as _enc


class _FakeEnc:
    def __init__(self, sizes=None):
        self._size_by_model = dict(sizes or {})
        self.released = []

    def release_unused(self, reason):
        self.released.append(reason)
        return True


@pytest.fixture
def unbound():
    omd._bound["encoder"] = None
    yield
    omd._bound["encoder"] = None


def test_the_need_is_the_smallest_verified_model_in_mib(unbound):
    assert omd.need_mb() == 0.0
    omd.bind(_FakeEnc({"a": 470 * 1024 * 1024, "b": 1100 * 1024 * 1024}))
    assert omd.need_mb() == 470.0


def test_an_act_releases_the_embedding_models_and_says_so(unbound, caplog):
    caplog.set_level(logging.WARNING, logger="meshembed_node.owner_memory_duty")
    enc = _FakeEnc({"a": 470 * 1024 * 1024})
    omd.bind(enc)
    reader = _false_reader([(1000.0, None, False)] * 3)
    assert omd.read_once(0.0, reader, 4) == "act"
    assert enc.released == ["owner_memory"]
    assert any("owner_memory.released" in r.getMessage() for r in caplog.records)


def test_the_return_waits_for_the_reserve_plus_the_smallest_model(unbound):
    omd.bind(_FakeEnc({"a": 470 * 1024 * 1024}))
    assert omd.read_once(0.0, _false_reader([(1000.0, None, False)]), 4) == "act"
    room_short = _false_reader([(4096.0 + 400.0, None, False)])     # reserve + 400 < reserve + 470
    got = _run(room_short, 5.0, 700.0, 5.0)
    assert got == []
    room_ok = _false_reader([(4096.0 + 500.0, None, False)])        # reserve + 500 >= reserve + 470
    got = _run(room_ok, 705.0, 1400.0, 5.0)
    assert got and got[0][1] == "return", got


def test_a_busy_encoder_is_not_released_under_an_act():
    e = _enc.Encoder.__new__(_enc.Encoder)
    e._cache = {"m": (_Model(), "sha", 0.0)}
    e._lock = _th.RLock()
    e._busy = 1
    e._sha_by_model = {"m": "sha"}
    e._size_by_model = {"m": 1}
    e._idle_release_off = False
    assert e.release_unused("owner_memory") is False
    assert "m" in e._cache


class _Model:
    pass


def test_an_idle_encoder_releases_all_models_and_keeps_its_shas(monkeypatch):
    monkeypatch.setattr(_enc, "_malloc_trim", lambda: False)
    monkeypatch.setattr(_enc, "_free_accelerator_memory", lambda: None)
    e = _enc.Encoder.__new__(_enc.Encoder)
    e._cache = {"m": (_Model(), "sha-m", 0.0)}
    e._lock = _th.RLock()
    e._busy = 0
    e._sha_by_model = {"m": "sha-m"}
    e._size_by_model = {"m": 1}
    e._idle_release_off = False
    assert e.release_unused("owner_memory") is True
    assert e._cache == {}
    assert e._sha_by_model == {"m": "sha-m"}, "the sha stays known: the model is still offered"


# --- two levels (auditor-3 17:47:44Z, point 1): level 1 at the act (no gate word; nothing offered or loaded); level 2 on a
# read under three quarters of the reserve (the gate says owner_memory; the duty's own gate stops the chat) ---
class _FakeDuty2:
    def __init__(self):
        self._lock = _th.RLock()


@pytest.fixture
def levels_reset():
    with omd._lock:
        omd._state.update({"acting": False, "rule": None, "rule_reserve": None, "last_pswpout": None})
    omd._level2["on"] = False
    omd._bound["duty"] = None
    omd._bound["encoder"] = None
    yield
    with omd._lock:
        omd._state.update({"acting": False, "rule": None, "rule_reserve": None, "last_pswpout": None})
    omd._level2["on"] = False
    omd._bound["duty"] = None
    omd._bound["encoder"] = None


def test_level_one_at_the_act_gives_no_gate_word_and_refuses_new_models(levels_reset):
    omd.bind(_FakeEnc({"a": 470 * 1024 * 1024}))
    assert omd.read_once(0.0, _false_reader([(1000.0, None, False)]), 4) == "act"
    assert omd.acting() is True
    assert omd.gated() is False, "the gate word must not come at the act: the embeddings get their turn first"
    assert omd.room_allowed() is False


def test_level_two_on_a_read_under_three_quarters_gives_the_gate_word(levels_reset):
    omd.bind(_FakeEnc({"a": 470 * 1024 * 1024}))
    reader = _false_reader([(1000.0, None, False)] * 10)
    assert omd.read_once(0.0, reader, 4) == "act"
    assert omd.gated() is False
    omd.read_once(5.0, reader, 4)                                   # 1000 < 3072 (three quarters of 4096)
    assert omd.gated() is True
    assert worker._gate_reason(None) == "owner_memory"


def test_between_three_quarters_and_the_line_only_level_one_holds(levels_reset):
    omd.bind(_FakeEnc({"a": 470 * 1024 * 1024}))
    assert omd.read_once(0.0, _false_reader([(1000.0, None, False)]), 4) == "act"
    omd.read_once(5.0, _false_reader([(3500.0, None, False)]), 4)  # 3500: above 3072, under 4096
    assert omd.gated() is False
    assert omd.acting() is True


def test_a_return_clears_both_levels(levels_reset):
    omd.bind(_FakeEnc({"a": 470 * 1024 * 1024}))
    omd.read_once(0.0, _false_reader([(1000.0, None, False)]), 4)
    omd.read_once(5.0, _false_reader([(1000.0, None, False)]), 4)
    assert omd.gated() is True
    got = _run(_false_reader([(4096.0 + 600.0, None, False)]), 10.0, 700.0, 5.0)
    assert got and got[0][1] == "return", got
    assert omd.gated() is False and omd.room_allowed() is True


def test_a_busy_encoder_is_asked_again_at_every_read_while_the_act_lasts(levels_reset):
    class _Busy(_FakeEnc):
        def __init__(self):
            super().__init__({"a": 470 * 1024 * 1024})
            self._cache = {"m": object()}
            self.calls = 0

        def release_unused(self, reason):
            self.calls += 1
            return self.calls >= 3                          # busy twice, then let go
    enc = _Busy()
    omd.bind(enc)
    reader = _false_reader([(1000.0, None, False)] * 10)
    omd.read_once(0.0, reader, 4)                           # the act: the first ask
    omd.read_once(5.0, reader, 4)                           # still busy: asked again
    omd.read_once(10.0, reader, 4)                          # let go now
    assert enc.calls == 3


def test_level_one_refuses_a_model_even_with_the_room_check_switched_off(monkeypatch):
    """auditor-3 (17:51:48Z): the owner's act comes before MESHEMBED_EMBED_ROOM_CHECK=0: nothing is offered or loaded."""
    monkeypatch.setenv("MESHEMBED_EMBED_ROOM_CHECK", "0")
    e = _enc.Encoder.__new__(_enc.Encoder)
    e._cache = {}
    e._lock = _th.RLock()
    try:
        _enc.set_owner_room_gate(lambda name=None: False)            # level 1 is on
        assert e.room("intfloat/anything") is False
        _enc.set_owner_room_gate(lambda name=None: True)             # the act is over
        assert e.room("intfloat/anything") is True                   # the switch 0 answers yes as before
    finally:
        _enc.set_owner_room_gate(None)


def test_level_one_offers_nothing_and_a_loaded_model_still_serves_the_piece_in_hand(monkeypatch):
    """auditor-3 (17:55:14Z): with the switch at 0 nothing is offered in level 1; a model already in memory answers the
    piece handed out just before the act (room(name) is yes for it); a model not loaded gets no room."""
    monkeypatch.setenv("MESHEMBED_EMBED_ROOM_CHECK", "0")
    e = _enc.Encoder.__new__(_enc.Encoder)
    e._cache = {"loaded": (object(), "sha", 0.0)}
    e._lock = _th.RLock()
    e._sha_by_model = {"loaded": "sha"}
    e._size_by_model = {"loaded": 1, "other": 1}
    try:
        _enc.set_owner_room_gate(lambda name=None: False)           # level 1
        assert e._offer_with_room([{"model_id": "other", "sha": "s", "last_used_at": 0.0}], None) == []
        assert e.room("loaded") is True, "the piece in hand uses the model in memory"
        assert e.room("other") is False, "no new model while the act lasts"
        _enc.set_owner_room_gate(lambda name=None: True)            # the act is over
        assert e.room("other") is True
    finally:
        _enc.set_owner_room_gate(None)


# --- auditor-3 (18:27:44Z): three faults, each with its test (developer, 2026-12-26) ---
def _seq(reads, step=5.0, start=0.0):
    """Reads at a 5 s cadence; returns the list of (time, avail) for a reader that replays them, and the next time."""
    return [(start + i * step, avail) for i, avail in enumerate(reads)]


def _feed_seq(seq, reserve_gb=None):
    out = []
    for t, avail in seq:
        out.append(omd.read_once(t, _false_reader([(avail, None, False)]), reserve_gb))
    return out


def test_a_single_dip_under_three_quarters_does_not_send_the_chat_away(levels_reset):
    omd.bind(_FakeEnc({"a": 470 * 1024 * 1024}))
    res = _feed_seq(_seq([700, 700, 700, 1000, 760, 1000, 1000]))   # act on the third read; one dip; then recovery
    assert res[2] == "act"
    assert omd.gated() is False, "one dip under three quarters must not gate (auditor-3 point 3)"


def test_three_reads_running_under_three_quarters_gate_the_chat(levels_reset):
    omd.bind(_FakeEnc({"a": 470 * 1024 * 1024}))
    _feed_seq(_seq([700, 700, 700, 700, 700, 700]))                  # act, then three more under three quarters
    assert omd.gated() is True


def test_one_read_under_half_gates_at_once(levels_reset):
    omd.bind(_FakeEnc({"a": 470 * 1024 * 1024}))
    _feed_seq(_seq([700, 700, 700, 400]))                            # act; then 400 is under half (512)
    assert omd.gated() is True


def test_a_reserve_changed_during_the_act_still_returns(levels_reset):
    """auditor-3 (18:27:44Z, point 2): the owner sets the reserve lower during the act; the same rule keeps the act and
    the room comes; without the fix the machine stays locked out with its memory free."""
    omd.bind(_FakeEnc({"a": 470 * 1024 * 1024}))
    # act at a reserve of 4 GiB: 2,500 MiB free is under three quarters of 4,096 (3,072) on three reads
    for t in (0.0, 5.0, 10.0):
        omd.read_once(t, _false_reader([(2500.0, None, False)]), 4)
    assert omd.acting() is True
    # the owner lowers the reserve to 2 GiB; 9,000 MiB free for two hours: the act returns
    got = []
    t = 15.0
    while t <= 2 * 3600:
        r = omd.read_once(t, _false_reader([(9000.0, None, False)]), 2)
        if r is not None:
            got.append((t, r))
        t += 5.0
    assert got and got[0][1] == "return", got
    assert omd.acting() is False
