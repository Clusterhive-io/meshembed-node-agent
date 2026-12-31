"""The launcher's worker (rev 2): the seven sequences of auditor-3 (22:01:00Z), the five clearing rows of auditor MAIN (22:00:55Z),
and one invariant over all orders (pure; any machine)."""
import itertools
import threading

import pytest

from meshembed_node import win_launch_worker as W


class _Launcher(W.Launcher):
    """Tests only: a launcher with a number writer that writes nothing. Production has no default (ValueError)."""

    def __init__(self, *a, **k):
        k.setdefault("take_number", lambda plan, kind: None)
        super().__init__(*a, **k)

pytestmark = pytest.mark.unit

NOW, MONO = 1_000_000.0, 500.0


class Srv:
    def __init__(self):
        self.gone = False
        self.stuck = False


class Fake:
    def __init__(self):
        self.now, self.mono = NOW, MONO
        self.alive = []            # handles alive as the fake sees them
        self.started, self.ended = [], []
        self.clear_result = {"link": False, "left": 0}
        self.clear_raises = False
        self.cleared = 0
        self.refuse = None
        self.expire_in_start = False
        self.error_after_start = False
        self.look_answer = ("none", [])
        self.verify = lambda new, cur: new["model"] == cur["model"]
        self.stuck_next_end = False
        self.end_raises = False
        self.start_sees_stop = None      # callable set by the test: the launcher's still_wanted

    def start_server(self, plan, still_wanted):
        if self.refuse:
            raise type("Refused", (Exception,), {"word": self.refuse})("refused")
        if self.expire_in_start:
            self.now = plan["expires_at"] + 1
        h = Srv()
        self.started.append(plan["plan_id"])
        self.alive.append(h)
        if self.error_after_start:
            self.now = self.now  # the error comes after the start, in the launcher (see the test)
        return h

    def end_server(self, h):
        self.ended.append(h)
        if self.end_raises:
            raise OSError("end raised")
        if self.stuck_next_end:
            h.stuck = True
            self.stuck_next_end = False
        if h.stuck:
            return                                    # a stuck server stays alive when asked
        h.gone = True
        if h in self.alive:
            self.alive.remove(h)

    def server_gone(self, h):
        return h.gone

    def clear(self, budget):
        self.cleared += 1
        if self.clear_raises:
            raise OSError("the clearing raised")
        return dict(self.clear_result)

    def look(self):
        return self.look_answer

    def clock(self):
        return self.now

    def mono_clock(self):
        return self.mono


def _L(f):
    return _Launcher(f.start_server, f.end_server, f.server_gone, f.clear, f.clock, f.mono_clock, f.verify, f.look)


def _plan(pid="A", expires=NOW + 600, model="m1"):
    return {"plan_id": pid, "expires_at": expires, "model": model}


def _settle(L, f, n=8):
    for _ in range(n):
        L.tick()


# ---- the seven sequences (22:01:00Z)
def test_seq1_a_stop_then_a_renewal_before_the_pass_the_stop_is_done():
    f = Fake()
    L = _L(f)
    L.start(_plan("A"), True)
    _settle(L, f, 3)
    assert L.running() == "A"
    L.stop("paused")
    L.renew(_plan("A2"), True)                     # refused: a renewal after a stop is not asked
    _settle(L, f)
    assert f.started == ["A"] and L.running() is None
    assert L.shown()["last"]["result"] == "stopped:paused"


def test_seq2_a_start_then_a_renewal_before_the_pass_the_start_runs_with_the_newer_plan():
    f = Fake()
    L = _L(f)
    L.start(_plan("A"), True)
    L.renew(_plan("A2"), True)
    _settle(L, f, 3)
    assert f.started == ["A2"] and L.running() == "A2"


def test_seq3_a_server_that_will_not_end_is_not_joined_by_b_until_it_is_seen_gone():
    f = Fake()
    L = _L(f)
    L.start(_plan("A"), True)
    _settle(L, f, 3)
    f.stuck_next_end = True
    L.stop("paused")
    L.start(_plan("B"), True)
    _settle(L, f, 4)
    assert f.started == ["A"], "B is not started beside A"
    assert len(f.alive) == 1 and L.shown()["worker"] in ("ok", "server_not_seen_gone") and L.running() is None
    f.alive[0].stuck = False
    f.alive[0].gone = True
    f.alive.clear()
    _settle(L, f, 4)
    assert f.started == ["A", "B"] and L.running() == "B"


def test_seq4_a_foreign_server_at_the_first_breath_means_no_start_until_it_is_asked_again():
    f = Fake()
    f.look_answer = ("foreign", [Srv()])
    L = _L(f)
    L.start(_plan("A"), True)
    _settle(L, f, 3)
    assert f.started == []
    f.now += 61
    f.look_answer = ("none", [])
    _settle(L, f, 4)
    assert f.started == ["A"]


def test_seq5_a_plan_that_runs_out_while_the_model_loads_is_ended_not_left_running():
    f = Fake()
    f.expire_in_start = True
    L = _L(f)
    L.start(_plan("A", expires=NOW + 600), True)
    _settle(L, f, 4)
    assert L.running() is None and f.alive == [], "no server is left running"
    assert L.shown()["last"]["result"] == "stopped:plan_expired"


def test_seq5b_an_error_after_the_start_ends_the_server():
    f = Fake()
    L = _L(f)

    def broken_clock():
        raise OSError("the clock failed after the start")
    L._clock = lambda: f.now
    L.start(_plan("A"), True)
    L.tick()                                       # the first breath
    f.clock = broken_clock
    L._clock = broken_clock
    L.run_pass()
    assert f.alive == [] or L.running() is None


def test_seq6_a_renewal_with_another_model_is_refused_the_old_model_stays():
    f = Fake()
    L = _L(f)
    L.start(_plan("A", model="m1"), True)
    _settle(L, f, 3)
    assert L.renew(_plan("A2", model="m2"), True) is True
    _settle(L, f, 3)
    assert L.running() == "A" and L.shown()["last"]["result"] == "refused:renewal_not_verified"


def test_seq7_the_record_after_a_stop_is_stopped_with_its_reason_and_whole_seconds():
    f = Fake()
    L = _L(f)
    L.start(_plan("A"), True)
    _settle(L, f, 3)
    L.stop("paused")
    _settle(L, f, 3)
    rec = L.shown()["last"]
    assert rec["result"] == "stopped:paused" and isinstance(rec["at"], int)


# ---- the five clearing rows (22:00:55Z)
def test_clearing_row1_nothing_running_after_a_power_cut_still_clears_once():
    f = Fake()
    L = _L(f)
    _settle(L, f, 4)
    assert f.cleared == 1


def test_clearing_row2_a_foreign_server_then_a_start_is_no_start():
    f = Fake()
    f.look_answer = ("foreign", [Srv()])
    L = _L(f)
    L.start(_plan("A"), True)
    _settle(L, f, 3)
    assert f.started == [] and L.shown()["last"]["result"] == "refused:foreign_server_left_alone"


def test_clearing_row3_an_orphan_not_seen_gone_is_no_start():
    f = Fake()
    o = Srv()
    o.stuck = True
    f.look_answer = ("ours", [o])
    f.end_server = lambda h: None
    L = _L(f)
    L.start(_plan("A"), True)
    _settle(L, f, 3)
    assert f.started == []


def test_clearing_row4_a_link_on_the_way_is_rights_not_removed_and_no_start_no_worker_failure():
    f = Fake()
    f.clear_result = {"link": True, "left": 0}
    L = _L(f)
    L.start(_plan("A"), True)
    _settle(L, f, 4)
    assert f.started == [] and L.shown()["rights"] == "rights_not_removed"
    assert L.shown()["worker"] == "ok"


def test_clearing_row5_a_server_not_seen_gone_then_a_start_is_no_start_and_one_server_at_most():
    f = Fake()
    L = _L(f)
    L.start(_plan("A"), True)
    _settle(L, f, 3)
    f.stuck_next_end = True
    L.stop("paused")
    L.start(_plan("B"), True)
    for _ in range(6):
        L.tick()
        assert len([h for h in f.alive if not h.gone]) <= 1
    assert f.started == ["A"]


# ---- the invariant: over all orders of three wishes, never two servers alive, never one the worker does not know,
#      never one alive after the last wish was a stop
WISHES = ["start A", "start B", "stop"]


@pytest.mark.parametrize("order", list(itertools.permutations(WISHES)))
def test_all_orders_of_three_wishes_keep_the_invariant(order):
    f = Fake()
    L = _L(f)
    for w in order:
        if w == "stop":
            L.stop("paused")
        else:
            L.start(_plan(w[-1]), True)
        for _ in range(3):
            L.tick()
            live = [h for h in f.alive if not h.gone]
            assert len(live) <= 1, "never two servers alive"
            assert all(h is (L._cur or {}).get("handle") for h in live) or not live, "never one the worker does not know"
    for _ in range(6):
        L.tick()
    if order[-1] == "stop" or ("stop" in order and order.index("stop") > max(order.index(w) for w in WISHES if w != "stop")):
        assert [h for h in f.alive if not h.gone] == [], "after a final stop nothing is alive"


def test_a_thread_loop_with_a_clearing_that_raises_still_has_one_server_at_most():
    f = Fake()
    f.clear_raises = True
    L = _L(f)
    L.start(_plan("A"), True)
    L.stop("paused")
    L.start(_plan("B"), True)
    worst = 0
    for _ in range(40):
        L.run_pass()
        worst = max(worst, len([h for h in f.alive if not h.gone]))
    assert worst <= 1


def test_the_wish_calls_return_at_once_while_the_worker_is_busy_clearing():
    import time
    gate = threading.Event()
    f = Fake()
    f.clear = lambda budget: (gate.wait(5), {"link": False, "left": 0})[1]
    L = _L(f)
    L.start(_plan("A"), True)
    _settle(L, f, 3)
    L.stop("paused")
    worker = threading.Thread(target=L.tick)
    worker.start()
    time.sleep(0.05)
    t0 = time.time()
    L.start(_plan("B"), True)
    L.stop("plan_revoked")
    took = time.time() - t0
    gate.set()
    worker.join(5)
    assert took < 0.05


def test_a_start_that_gives_no_handle_is_recorded_and_nothing_is_known_to_run():
    f = Fake()
    f.start_server = lambda plan, sw: None
    L = _L(f)
    L.start(_plan("A"), True)
    _settle(L, f, 3)
    assert L.running() is None and L.shown()["last"]["result"] == "refused:server_not_started"


def test_a_refused_start_is_recorded_by_its_word():
    f = Fake()
    f.refuse = "job_limit_not_set"
    L = _L(f)
    L.start(_plan("A"), True)
    _settle(L, f, 3)
    assert f.started == [] and L.shown()["last"]["result"] == "refused:job_limit_not_set"


def test_a_plan_number_is_started_once():
    f = Fake()
    L = _L(f)
    L.start(_plan("A"), True)
    _settle(L, f, 3)
    L.stop("paused")
    _settle(L, f, 3)
    L.start(_plan("A"), True)
    _settle(L, f, 3)
    assert f.started == ["A"] and L.shown()["last"]["result"] == "refused:plan_replayed"


def test_a_worker_failure_is_named_and_the_first_breath_runs_again():
    f = Fake()
    L = _L(f)
    L.start(_plan("A"), True)
    _settle(L, f, 3)

    def boom():
        raise OSError("the look failed")
    L._look = boom
    L._breath_done = False
    L._look_at = None
    L.run_pass()
    assert L.shown()["worker"] == "worker_failed" and L._breath_done is False


# ---- auditor-3's eleven sequences (22:07:28Z), as tests by name; their failing ones are the rev 3 changes
def test_seq8_the_same_plan_again_while_it_runs_is_nothing_to_do():
    f = Fake()
    L = _L(f)
    L.start(_plan("A"), True)
    _settle(L, f, 3)
    L.start(_plan("A"), True)
    _settle(L, f, 3)
    assert f.started == ["A"] and L.running() == "A"
    assert L.shown()["last"]["result"] == "started:A"


def test_seq9_an_end_that_raises_then_a_start_b_is_no_start_and_a_stays_known():
    f = Fake()
    L = _L(f)
    L.start(_plan("A"), True)
    _settle(L, f, 3)
    f.end_raises = True
    L.stop("paused")
    _settle(L, f, 3)
    assert f.started == ["A"] and L.running() is None, "while the end raises: no start, nothing claimed to run"
    f.end_raises = False
    L.start(_plan("B"), True)
    _run(f, L, 40)                        # the end is asked again at 15 s, not at each pass: 20 s
    assert f.started == ["A", "B"] and L.running() == "B", "the end works again: seen gone settles the block; B runs"


def test_seq10_a_clearing_that_raises_then_a_start_b_is_no_start():
    f = Fake()
    L = _L(f)
    L.start(_plan("A"), True)
    _settle(L, f, 3)
    f.clear_raises = True
    L.stop("paused")
    _settle(L, f, 3)
    L.start(_plan("B"), True)
    _settle(L, f, 3)
    assert f.started == ["A"] and L.shown()["rights"] == "rights_not_removed"


def test_seq11_the_first_breath_with_nothing_running_clears_once():
    f = Fake()
    L = _L(f)
    _settle(L, f, 4)
    assert f.cleared == 1


def test_a_stop_during_the_start_is_seen_by_the_start_and_no_server_runs():
    f = Fake()
    L = _L(f)
    holder = {}

    def start_that_hears_a_stop(plan, still_wanted):
        holder["L"].stop("paused")                # the duty's stop arrives while the model is loading
        if not still_wanted():
            return None                           # the start aborts; nothing is left running
        return Srv()
    f.start_server = start_that_hears_a_stop
    holder["L"] = L = _L(f)
    L.start(_plan("A"), True)
    _settle(L, f, 4)
    assert L.running() is None and f.alive == []


def test_a_server_that_is_not_seen_gone_is_asked_again_every_fifteen_seconds():
    f = Fake()
    L = _L(f)
    L.start(_plan("A"), True)
    _settle(L, f, 3)
    f.stuck_next_end = True
    L.stop("paused")
    _settle(L, f, 2)
    for _ in range(6):
        f.now += 5
        f.mono += 5
        _settle(L, f, 1)
    assert len(f.ended) >= 3, "the end is asked again, not only looked at"


def test_a_renewal_number_is_a_used_number():
    f = Fake()
    L = _L(f)
    L.start(_plan("A", model="m1"), True)
    _settle(L, f, 3)
    L.renew(_plan("A2", model="m1"), True)
    _settle(L, f, 3)
    assert L.running() == "A2"
    L.stop("paused")
    _settle(L, f, 3)
    L.start(_plan("A2", model="m1"), True)
    _settle(L, f, 3)
    assert f.started == ["A"], "A2 was used by the renewal: not started again"


# ---- the invariant with one error of each call (start, end, gone, clear), over all orders of three or four wishes
class FlakyFake(Fake):
    def __init__(self, fail_call):
        super().__init__()
        self.fail_call = fail_call
        self.failed = False

    def _maybe(self, name):
        if self.fail_call == name and not self.failed:
            self.failed = True
            raise OSError(f"{name} raised once")

    def start_server(self, plan, still_wanted):
        self._maybe("start")
        return super().start_server(plan, still_wanted)

    def end_server(self, h):
        self._maybe("end")
        return super().end_server(h)

    def server_gone(self, h):
        self._maybe("gone")
        return h.gone

    def clear(self, budget):
        self._maybe("clear")
        return super().clear(budget)


WISHES4 = ["start A", "start B", "renew A", "stop"]


@pytest.mark.parametrize("fail_call", ["start", "end", "gone", "clear"])
@pytest.mark.parametrize("order", list(itertools.permutations(WISHES4)))
def test_all_orders_of_four_wishes_with_one_error_in_each_call_keep_the_invariant(order, fail_call):
    f = FlakyFake(fail_call)
    L = _L(f)
    for w in order:
        if w == "stop":
            L.stop("paused")
        elif w == "renew A":
            L.renew(_plan("A"), True)
        else:
            L.start(_plan(w[-1]), True)
        for _ in range(3):
            L.run_pass()
            live = [h for h in f.alive if not h.gone]
            assert len(live) <= 1, "never two alive"
            assert all(h is (L._cur or {}).get("handle") for h in live) or not live, "never one the worker does not know"
    for _ in range(12):
        f.now += 20                                   # time goes on between the passes: an end is asked again
        f.mono += 20
        L.run_pass()
    if order.index("stop") > max(order.index(w) for w in WISHES4 if w != "stop"):
        assert [h for h in f.alive if not h.gone] == [], "after a final stop, nothing is alive once the end works again"


# ---- rev 4 (auditor-3 22:09:41Z, auditor MAIN 22:09:38Z)
def test_rev4_c_an_end_that_raises_but_finds_the_server_gone_settles_the_end():
    f = Fake()
    L = _L(f)
    L.start(_plan("A"), True)
    _settle(L, f, 3)
    f.end_raises = True
    L.stop("paused")
    _settle(L, f, 2)
    f.end_raises = False
    f.alive.clear()                       # the server is gone although the end raised
    for h in f.ended:
        h.gone = True
    f.now += 5
    f.mono += 5
    _settle(L, f, 4)
    L.start(_plan("B"), True)
    _settle(L, f, 6)
    assert L.running() == "B", "the end is settled by seen gone; B runs"


def test_rev4_d_two_entries_that_will_not_go_then_a_start_clears_once_and_starts():
    f = Fake()
    L = _L(f)
    f.clear_result = {"link": False, "left": 2}     # two entries that will not be deleted
    L.start(_plan("A"), True)
    _settle(L, f, 6)
    assert f.cleared >= 1
    assert L.running() == "A", "only a link blocks; left entries do not"


def test_rev4_d_a_link_in_the_clearing_blocks_the_start_and_says_so():
    f = Fake()
    L = _L(f)
    f.clear_result = {"link": True, "left": 0}
    L.start(_plan("A"), True)
    _settle(L, f, 6)
    assert L.running() is None
    assert "rights_not_removed" in str(L.shown()), "a link is shown by its closed-list word"


def test_rev4_b_a_start_for_the_running_number_is_nothing_to_do():
    f = Fake()
    L = _L(f)
    L.start(_plan("A"), True)
    _settle(L, f, 3)
    L.start(_plan("A"), True)
    _settle(L, f, 3)
    assert f.started == ["A"], "the running number is not started again"


def test_rev4_h_server_gone_raising_inside_the_pass_does_not_stop_the_pass():
    f = Fake()
    L = _L(f)
    L.start(_plan("A"), True)
    _settle(L, f, 3)

    def boom(h):
        raise OSError("server_gone raised")

    L._server_gone = boom                 # the cleanup inside run_pass
    L.stop("paused")
    for _ in range(4):
        f.now += 5
        f.mono += 5
        L.run_pass()                      # must not raise out of the pass
    assert f.ended, "the stop was still carried out although server_gone raised"


def test_rev4_refusal_is_recorded_once_with_the_plan_number_and_first_time():
    f = Fake()
    L = _L(f)
    f.refuse = "server_not_started"
    L.start(_plan("A"), True)
    _settle(L, f, 3)
    first = L.shown()["last"]
    f.now += 30
    f.mono += 30
    _settle(L, f, 3)
    last = L.shown()["last"]
    assert last["plan_id"] == "A"
    assert last["result"] == "refused:server_not_started"
    assert last["at"] == first["at"], "the at is the first refusal time"


def test_rev4_random_run_with_fixed_seed_after_the_errors_a_new_start_brings_a_chat():
    import random
    rng = random.Random(20261227)
    for _ in range(40):
        f = Fake()
        L = _L(f)
        for _step in range(25):
            choice = rng.randrange(7)
            if choice == 0:
                L.start(_plan("P%d" % rng.randrange(3)), True)
            elif choice == 1:
                L.stop("paused")
            elif choice == 2:
                f.end_raises = rng.random() < 0.5
            elif choice == 3:
                f.clear_raises = rng.random() < 0.3
            elif choice == 4:
                f.stuck_next_end = rng.random() < 0.3
            elif choice == 5:
                f.refuse = rng.choice([None, "server_not_started"])
            f.now += 5
            f.mono += 5
            L.tick()
        f.end_raises = False
        f.clear_raises = False
        f.stuck_next_end = False
        f.refuse = None
        for h in f.alive:
            h.stuck = False
        L.stop("paused")
        _settle(L, f, 30)
        f.now += 5
        f.mono += 5
        L.start(_plan("LAST"), True)
        for _ in range(24):               # two minutes at five seconds a pass
            f.now += 5
            f.mono += 5
            L.tick()
        assert L.running() == "LAST", "after all errors are over, a new start brings a chat within two minutes"


# ---- copied cases of auditor-3 (worker_sequences_r2, 12-27) and auditor MAIN (TRY_LAUNCHER_WORKER_BLOCKED, 12-27); not run as repo code
def _run(f, L, n, step=0.5):
    for _ in range(n):
        L.tick()
        f.now += step
        f.mono += step


def test_copied_e_a_link_blocks_the_start_for_100_s_and_clears_at_most_once_a_minute():
    f = Fake()
    L = _L(f)
    f.clear_result = {"link": True, "left": 0}
    L.start(_plan("A"), True)
    _run(f, L, 200)                       # 100 s
    assert L.running() is None
    assert f.cleared <= 2, "clearing at most once a minute while the link stays"
    f.clear_result = {"link": False, "left": 0}
    _run(f, L, 240)                       # the clearing is paced at once a minute: wait two minutes
    assert L.running() == "A", "the link taken away: A starts"


def test_copied_6_a_clearing_that_raises_for_100_s_then_works_again_and_A_starts():
    f = Fake()
    L = _L(f)
    f.clear_raises = True
    L.start(_plan("A"), True)
    _run(f, L, 200)
    assert L.running() is None
    f.clear_raises = False
    _run(f, L, 200)
    assert L.running() == "A"


def test_copied_7_a_foreign_server_for_100_s_then_gone_and_A_starts():
    f = Fake()
    L = _L(f)
    f.look_answer = ("foreign", [1])
    L.start(_plan("A"), True)
    _run(f, L, 200)
    assert L.running() is None and f.started == []
    f.look_answer = ("none", [])
    _run(f, L, 200)
    assert L.running() == "A"


def test_copied_4_a_start_without_a_handle_then_B_starts_after_it():
    f = Fake()
    L = _L(f)
    real = f.start_server
    calls = []

    def no_handle_once(plan, still_wanted):
        calls.append(plan["plan_id"])
        if len(calls) == 1:
            return None                   # the start gave no handle
        return real(plan, still_wanted)

    f.start_server = no_handle_once
    L = _Launcher(f.start_server, f.end_server, f.server_gone, f.clear, f.clock, f.mono_clock, f.verify, f.look)
    L.start(_plan("A"), True)
    _run(f, L, 8)
    L.start(_plan("B"), True)
    _run(f, L, 400)
    assert L.running() == "B", "after one start without a handle, B runs"


def test_copied_b_the_same_plan_started_again_is_nothing_to_do():
    f = Fake()
    L = _L(f)
    L.start(_plan("A"), True)
    _run(f, L, 6)
    L.start(_plan("A"), True)
    _run(f, L, 6)
    assert f.started == ["A"]


def test_copied_random_renewals_and_errors_300_runs_fixed_seed_no_two_alive_chat_comes_back():
    import random
    rng = random.Random(1)
    bad = []
    for _ in range(300):
        f = Fake()
        L = _L(f)
        hist = []
        n = 0
        for _step in range(rng.randint(3, 9)):
            op = rng.choice(["start", "start", "renew", "stop", "tick", "tick", "err", "ok", "wait"])
            hist.append(op)
            if op == "start":
                n += 1
                L.start(_plan("P%d" % n), True)
            elif op == "renew":
                n += 1
                L.renew(_plan("P%d" % n, model="m1"), True)
            elif op == "stop":
                L.stop("paused")
            elif op == "err":
                f.end_raises = rng.random() < 0.5
                f.clear_raises = rng.random() < 0.5
            elif op == "ok":
                f.end_raises = False
                f.clear_raises = False
            elif op == "wait":
                f.now += 30
                f.mono += 30
            else:
                L.tick()
            if sum(1 for h in f.alive if not h.gone) > 1:
                bad.append(("two alive", list(hist)))
        f.end_raises = False
        f.clear_raises = False
        L.stop("x")
        _run(f, L, 16)
        n += 1
        L.start(_plan("Z"), True)
        _run(f, L, 240)
        if L.running() != "Z":
            bad.append(("chat never comes back", list(hist)))
    assert not bad, bad[:3]


# ---- auditor MAIN 22:14:52Z: a renewal walks past blocks (tried); a stuck end asked 200 times in 100 s (tried)
def test_auditor8_a_link_then_a_renewal_with_no_server_starts_nothing():
    f = Fake()
    L = _L(f)
    f.clear_result = {"link": True, "left": 0}
    _run(f, L, 4)
    L.renew(_plan("A"), True)
    _run(f, L, 10)
    assert L.running() is None and f.started == [], "a renewal with no server is a start: the block stands"


def test_auditor8b_run_stop_link_then_a_renewal_starts_nothing():
    f = Fake()
    L = _L(f)
    L.start(_plan("A"), True)
    _run(f, L, 4)
    f.clear_result = {"link": True, "left": 0}
    L.stop("paused")
    _run(f, L, 4)
    L.renew(_plan("A2"), True)
    _run(f, L, 10)
    assert L.running() is None
    assert f.started == ["A"], "A2 is not started over the link"


def test_auditor9_a_server_that_will_not_end_is_asked_every_fifteen_seconds_not_every_pass():
    f = Fake()
    L = _L(f)
    L.start(_plan("A"), True)
    _run(f, L, 4)
    f.alive[0].stuck = True               # the server stays alive when asked
    L.stop("paused")
    _run(f, L, 200)                       # 100 s at half a second a pass
    asked = len(f.ended)
    assert 3 <= asked <= 10, "asked every 15 s: about 7 times in 100 s, not 200"


# ---- auditor-3 22:15:27Z: every word the reader can see stands in the closed list
def _words_ok(shown):
    W = W_mod
    bad = []
    last = shown.get("last")
    if last and last.get("result"):
        kind, _, word = last["result"].partition(":")
        if kind == "started":
            pass
        elif kind == "stopped" and word not in W.STOP_WORDS:
            bad.append(last["result"])
        elif kind == "refused" and word not in W.REFUSAL_WORDS:
            bad.append(last["result"])
        elif kind not in ("started", "stopped", "refused"):
            bad.append(last["result"])
    if shown.get("worker") not in (None, *W.WORKER_WORDS):
        bad.append("worker=" + str(shown.get("worker")))
    if shown.get("rights") not in (None, "pending", "ok", "rights_not_removed"):
        bad.append("rights=" + str(shown.get("rights")))
    return bad


W_mod = W


def test_every_shown_word_stands_in_the_closed_list_over_a_seeded_run():
    import random
    rng = random.Random(7)
    bad = []
    for _ in range(120):
        f = Fake()
        L = _L(f)
        for _step in range(20):
            op = rng.randrange(8)
            if op == 0:
                L.start(_plan("P%d" % rng.randrange(3)), True)
            elif op == 1:
                L.stop(rng.choice(["paused", "replaced", "something else"]))
            elif op == 2:
                f.end_raises = rng.random() < 0.5
            elif op == 3:
                f.clear_raises = rng.random() < 0.4
            elif op == 4:
                f.clear_result = {"link": rng.random() < 0.3, "left": rng.randrange(2)}
            elif op == 5:
                f.look_answer = rng.choice([("none", []), ("foreign", [1]), ("ours", [])])
            elif op == 6:
                f.refuse = rng.choice([None, "server_not_started"])
            else:
                f.now += 5
                f.mono += 5
            L.tick()
            bad.extend(_words_ok(L.shown()))
    assert not bad, sorted(set(bad))[:5]


def test_r3_a_failure_while_running_with_a_stuck_server_gets_the_end_asked_again_and_it_ends():
    f = Fake()
    L = _L(f)
    L.start(_plan("A"), True)
    _run(f, L, 4)
    f.alive[0].stuck = True                  # the server will not end when first asked
    real_settle = L._settle
    calls = []

    def boom_once(now):
        calls.append(now)
        if len(calls) == 1:
            raise ValueError("a failure in the pass")
        return real_settle(now)

    L._settle = boom_once
    L.run_pass()                             # the failure: the pass ends the server (no stop was asked)
    L._settle = real_settle
    f.alive[0].stuck = False                 # the server can end now
    for _ in range(60):
        L.run_pass()
        f.now += 0.5
        f.mono += 0.5
    assert f.alive == [], "the end is asked again after a failure while running, and the server ends"


def test_k_server_gone_raises_once_while_the_end_does_not_take_then_the_end_is_asked_again():
    # auditor-3 sequence k (22:17:19Z): one server_gone raising, the end not taking at once
    f = Fake()
    L = _L(f)
    L.start(_plan("A"), True)
    _run(f, L, 4)
    f.alive[0].stuck = True
    real_gone = L._server_gone
    raised = [False]

    def gone_once(h):
        if not raised[0]:
            raised[0] = True
            raise OSError("server_gone raised once")
        return real_gone(h)

    L._server_gone = gone_once
    L.run_pass()                             # the failure: the end is asked once, the server stays
    assert L.running() is None, "after the failure nothing is claimed to run"
    f.alive[0].stuck = False
    for _ in range(1200):                    # 600 s
        L.run_pass()
        f.now += 0.5
        f.mono += 0.5
    assert f.alive == [], "the end is asked again and the server ends; never left alive for ever"


# ---- auditor-3 22:21:08Z: a wish that arrives in the middle of a pass (worker_wish_in_the_middle, 8b59d7e4a2fe)
class _DutyInAfterRelease:
    """the launcher's lock; after the worker's n-th release the duty's thread is let in once"""

    def __init__(self, lock, n, fn):
        self.lock, self.n, self.fn = lock, n, fn

    def __enter__(self):
        self.lock.acquire()
        return self

    def __exit__(self, *exc):
        self.lock.release()
        if self.fn:
            self.n -= 1
            if self.n == 0:
                fn, self.fn = self.fn, None
                fn()


@pytest.mark.parametrize("n", range(1, 8))
def test_wish_B_left_in_the_middle_of_a_pass_is_not_lost_start_B(n):
    f = Fake()
    L = _L(f)
    _run(f, L, 6)
    L.start(_plan("A"), True)                 # A is the wish the pass reads
    L._lock = _DutyInAfterRelease(L._lock, n, lambda: L.start(_plan("B"), True))
    _run(f, L, 60)
    assert L.running() == "B", "B is not wiped out by the pass that read A (release %d)" % n


@pytest.mark.parametrize("n", range(1, 8))
def test_wish_stop_then_B_left_in_the_middle_of_a_pass_is_not_lost(n):
    f = Fake()
    L = _L(f)
    _run(f, L, 6)
    L.start(_plan("A"), True)                 # A is the wish the pass reads

    def stop_then_b():
        L.stop("paused")
        L.start(_plan("B"), True)

    L._lock = _DutyInAfterRelease(L._lock, n, stop_then_b)
    _run(f, L, 60)
    assert L.running() == "B", "B runs after a stop (release %d)" % n


def test_release_gets_the_handle_once_after_seen_gone_and_before_the_state_is_cleared():
    f = Fake()
    released = []
    L = _Launcher(f.start_server, f.end_server, f.server_gone, f.clear, f.clock, f.mono_clock, f.verify, f.look,
                   release=released.append)
    L.start(_plan("A"), True)
    _run(f, L, 4)
    handle = f.alive[0]
    L.stop("paused")
    _run(f, L, 10)
    assert released == [handle], "the handles are given back once the server is seen gone"


def test_release_that_raises_is_called_once_and_never_again_with_that_handle():
    f = Fake()
    calls = []

    def bad_release(h):
        calls.append(h)
        raise OSError("close failed")

    L = _Launcher(f.start_server, f.end_server, f.server_gone, f.clear, f.clock, f.mono_clock, f.verify, f.look,
                   release=bad_release)
    L.start(_plan("A"), True)
    _run(f, L, 4)
    L.stop("paused")
    _run(f, L, 40)
    assert len(calls) == 1, "a handle that was given to release is never given again"


# ---- auditor-3 22:31:02Z item 1: the worker takes the number, right before the start and when a renewal is really taken
def _L_take(f, take):
    return _Launcher(f.start_server, f.end_server, f.server_gone, f.clear, f.clock, f.mono_clock, f.verify, f.look,
                      take_number=take)


def test_take_is_called_before_the_start_and_the_start_follows():
    f = Fake()
    order = []
    L = _L_take(f, lambda plan, kind: order.append(("take", plan["plan_id"], kind)))
    real = f.start_server

    def start(plan, still):
        order.append(("start", plan["plan_id"]))
        return real(plan, still)

    L.start(_plan("A"), True)
    f.start_server = start
    L._start_server = start
    _run(f, L, 6)
    assert order[0] == ("take", "A", "start") and ("start", "A") in order[1:]


def test_a_take_that_raises_means_no_start_and_refused_worker_failed():
    f = Fake()

    def boom(plan, kind):
        raise OSError("disk")

    L = _L_take(f, boom)
    L.start(_plan("A"), True)
    _run(f, L, 6)
    assert f.started == [] and L.shown()["last"]["result"] == "refused:worker_failed"   # not a replay (auditor-3 03:07:33Z)


def test_a_renewal_take_that_raises_moves_nothing():
    f = Fake()
    taken = []

    def take(plan, kind):
        taken.append((plan["plan_id"], kind))
        if kind == "renew":
            raise OSError("disk")

    L = _L_take(f, take)
    L.start(_plan("A"), True)
    _run(f, L, 6)
    L.renew(_plan("A2"), True)
    _run(f, L, 6)
    assert ("A2", "renew") in taken and L.running() == "A"
    assert L.shown()["last"]["result"] == "refused:worker_failed"      # a failed write is not a replay (auditor-3 03:07:33Z)


# ---- careful head step 2: the output mark is the worker's, in the record of each server, made new at each start
def test_the_mark_is_set_once_the_server_answers_and_stop_keeping_is_called_once():
    f = Fake()
    calls = []
    L = _Launcher(f.start_server, f.end_server, f.server_gone, f.clear, f.clock, f.mono_clock, f.verify, f.look,
                   health=lambda h: True, stop_keeping=lambda h: calls.append(h))
    L.start(_plan("A"), True)
    _run(f, L, 8)
    assert L.kept() is True and len(calls) == 1


def test_the_mark_is_not_set_while_the_server_does_not_answer():
    f = Fake()
    calls = []
    L = _Launcher(f.start_server, f.end_server, f.server_gone, f.clear, f.clock, f.mono_clock, f.verify, f.look,
                   health=lambda h: False, stop_keeping=lambda h: calls.append(h))
    L.start(_plan("A"), True)
    _run(f, L, 8)
    assert L.kept() is False and calls == []


def test_a_new_start_makes_a_new_mark_and_the_old_one_is_not_carried_over():
    f = Fake()
    calls = []
    L = _Launcher(f.start_server, f.end_server, f.server_gone, f.clear, f.clock, f.mono_clock, f.verify, f.look,
                   health=lambda h: True, stop_keeping=lambda h: calls.append(h))
    L.start(_plan("A"), True)
    _run(f, L, 8)
    L.stop("paused")
    _run(f, L, 40)
    L.start(_plan("B"), True)
    _run(f, L, 2)
    assert L.kept() is False and len(calls) == 1 or len(calls) == 2, "the old mark is not carried over: one call per start"
    _run(f, L, 8)
    assert len(calls) == 2 and L.kept() is True


# ---- careful head step 3: the drain asks the worker whether a server is left, not the shown word
def test_has_server_stays_true_while_the_end_is_not_seen_gone_though_running_is_empty():
    f = Fake()
    L = _L(f)
    L.start(_plan("A"), True)
    _run(f, L, 4)
    f.alive[0].stuck = True
    L.stop("paused")
    _run(f, L, 2)
    assert L.running() is None and L.has_server() is True
    f.alive[0].stuck = False
    _run(f, L, 60)
    assert L.has_server() is False


# ---- careful head step 4 (joint test, auditor MAIN 22:30:19Z): the worker, clear_gated and the clearing's question
# together; only the Windows edge is faked (the file system's answers: is_link, clear_one)
def _joint(f, is_link, clear_one):
    from meshembed_node import win_launch_rights as R
    base = "C:\\\\b"
    args = dict(base=base, server_dir=base + "\\\\server", runtime_dir=base + "\\\\run", model_dir=base + "\\\\model",
                socket_dir=base + "\\\\sock", packages_root="C:\\\\p", moniker="M", container_exists=False)

    def clear(budget):
        return R.clear_gated(True, args["base"], args["runtime_dir"], args["model_dir"],
                             args["socket_dir"], None, args["packages_root"], args["moniker"], args["container_exists"],
                             is_link, lambda p, keep=(), until=None, clock=None: clear_one(p), until=None, clock=None)

    return _Launcher(f.start_server, f.end_server, f.server_gone, clear, f.clock, f.mono_clock, f.verify, f.look)


def test_joint_a_file_that_never_goes_lets_the_chat_start_and_shows_rights_not_removed():
    f = Fake()
    L = _joint(f, is_link=lambda p: False, clear_one=lambda p, keep=(), until=None, clock=None: (0, 1))
    L.start(_plan("A"), True)
    _run(f, L, 60)
    assert L.running() == "A", "a file that will not go is left: the chat starts"
    assert L.shown()["rights"] == "rights_not_removed"


def test_joint_a_junction_in_place_of_the_socket_folder_means_no_start():
    f = Fake()
    L = _joint(f, is_link=lambda p: p == "C:\\\\b\\\\sock", clear_one=lambda p, keep=(), until=None, clock=None: (0, 0))
    L.start(_plan("A"), True)
    _run(f, L, 60)
    assert L.running() is None and f.started == [], "a link on the way: no start"


# ---- point 3 (auditor-3 16:26:42Z, 3; auditor MAIN 16:25:58Z, 3): a renewal the clock refuses costs no number
def test_a_renewal_the_clock_refuses_writes_no_number_and_gets_its_word():
    f = Fake()
    taken = []
    L = _Launcher(f.start_server, f.end_server, f.server_gone, f.clear, f.clock, f.mono_clock, f.verify, f.look,
                  take_number=lambda plan, kind: taken.append((plan["plan_id"], kind)))
    L.start(_plan("A"), True)
    _run(f, L, 6)
    before = list(taken)
    L.renew(_plan("A2", expires=int(f.now) + 10 * 24 * 3600), True)   # past the longest plan: the clock says no
    _run(f, L, 6)
    assert taken == before, "no number is written for a renewal the clock refuses"
    assert L.shown()["last"]["result"] == "refused:renewal_not_verified" and L.running() == "A"


def test_a_renewal_with_the_plan_that_runs_is_nothing_to_do():
    f = Fake()
    taken = []
    L = _Launcher(f.start_server, f.end_server, f.server_gone, f.clear, f.clock, f.mono_clock, f.verify, f.look,
                  take_number=lambda plan, kind: taken.append((plan["plan_id"], kind)))
    L.start(_plan("A"), True)
    _run(f, L, 6)
    L.renew(_plan("A"), True)
    _run(f, L, 6)
    assert ("A", "renew") not in taken and L.running() == "A"


# ---- auditor MAIN 18:31:53Z, 1 and 2: a stop during the start is no refusal and no block; a refused start owes a clearing
def test_a_stop_while_the_start_works_is_no_refusal_and_no_block():
    f = Fake()
    seen = {}

    real_start = f.start_server

    def start_then_stop(plan, still_wanted):
        if plan["plan_id"] != "A":
            return real_start(plan, still_wanted)
        L.stop("owner_active")                     # the stop comes while the start works
        seen["wanted"] = still_wanted()
        raise W.NotWanted()

    L = _Launcher(start_then_stop, f.end_server, f.server_gone, f.clear, f.clock, f.mono_clock, f.verify, f.look)
    L.start(_plan("A"), True)
    _run(f, L, 10)                                 # the owed clearing goes first; then the stop is shown
    assert seen.get("wanted") is False, "still_wanted answers False after the stop"
    assert L._blocks == {}, "a stop during the start blocks nothing"
    assert (L.shown()["last"] or {}).get("result") == "stopped:owner_active"
    L.start(_plan("B"), True)
    _run(f, L, 6)
    assert L.running() == "B", "a new plan starts afterwards"


def test_a_refused_start_owes_a_clearing_so_what_it_made_is_cleared():
    f = Fake()
    cleared = []

    def boom(plan, still_wanted):
        raise OSError("the folder could not be made")

    def clear(budget):
        cleared.append(budget)
        return {"link": False, "left": 0}

    L = _Launcher(boom, f.end_server, f.server_gone, clear, f.clock, f.mono_clock, f.verify, f.look)
    _run(f, L, 4)                                  # the first breath and its own clearing go first
    before = len(cleared)
    L.start(_plan("A"), True)
    _run(f, L, 6)
    assert len(cleared) > before, "the refused start owes a clearing of its own"


def test_ours_beside_a_foreign_one_is_ended_and_the_start_waits():
    f = Fake()
    L = _Launcher(f.start_server, f.end_server, f.server_gone, f.clear, f.clock, f.mono_clock, f.verify, f.look)
    ours = Srv()
    f.alive.append(ours)
    f.look_answer = ("foreign", [ours])
    L.start(_plan("A"), True)
    _run(f, L, 6)
    assert ours in f.ended, "what is proved ours is ended even when a foreign one stands"
    assert L.running() is None and f.started == [], "the start waits for the foreign one"


# ---- auditor-3 23:08:38Z table and auditor MAIN 23:08:37Z: one look-and-act function; every item released once per look
def _looking(f, released):
    return _Launcher(f.start_server, f.end_server, f.server_gone, f.clear, f.clock, f.mono_clock, f.verify, f.look,
                     release=released.append)


def test_row1_ours_beside_a_foreign_one_goes_at_the_first_ask_and_its_handles_are_given_back():
    f = Fake()
    released = []
    ours = Srv()
    f.alive.append(ours)
    f.look_answer = ("foreign", [ours])
    L = _looking(f, released)
    L.start(_plan("A"), True)
    _run(f, L, 240)                                       # two minutes on the fake clock
    assert ours in f.ended and len(released) == len(f.ended), "every look gives back what it opened"
    assert L.running() is None and f.started == []


def test_row2_ours_beside_a_foreign_one_that_needs_a_second_ask_is_asked_again_and_released_each_look():
    f = Fake()
    released = []
    ours = Srv()
    ours.stuck = True                                     # does not go at the first request
    f.alive.append(ours)
    f.look_answer = ("foreign", [ours])
    L = _looking(f, released)
    L.start(_plan("A"), True)
    _run(f, L, 240)                                       # two minutes: the look comes again at one minute
    assert len(f.ended) >= 2, "asked again at the next look, not never"
    assert len(released) == len(f.ended), "each look gives back its handles"


def test_row3_ours_alone_that_needs_a_second_ask_is_asked_again_and_released_each_look():
    f = Fake()
    released = []
    ours = Srv()
    ours.stuck = True
    f.alive.append(ours)
    f.look_answer = ("ours", [ours])
    L = _looking(f, released)
    _run(f, L, 240)
    assert len(f.ended) >= 2 and len(released) == len(f.ended)


def _run_pass(f, L, n, step=0.5):
    for _ in range(n):
        L.run_pass()
        f.now += step
        f.mono += step


# ---- auditor MAIN 23:11:03Z: the worker's word of trouble goes back to "ok" when its cause is gone (one test per word)
def test_the_foreign_word_goes_back_to_ok_when_the_foreign_server_is_gone():
    f = Fake()
    f.look_answer = ("foreign", [])
    L = _Launcher(f.start_server, f.end_server, f.server_gone, f.clear, f.clock, f.mono_clock, f.verify, f.look)
    _run_pass(f, L, 6)
    assert L.shown()["worker"] == "foreign_server_left_alone"
    f.look_answer = ("none", [])
    _run_pass(f, L, 240)
    assert L.shown()["worker"] == "ok"


def test_worker_failed_goes_back_to_ok_after_a_pass_without_failure():
    f = Fake()
    L = _Launcher(f.start_server, f.end_server, f.server_gone, f.clear, f.clock, f.mono_clock, f.verify, f.look)
    L._show(worker="worker_failed")
    _run_pass(f, L, 2)
    assert L.shown()["worker"] == "ok"


def test_clear_failed_goes_back_to_ok_after_a_clearing_that_went_through():
    f = Fake()
    L = _Launcher(f.start_server, f.end_server, f.server_gone, f.clear, f.clock, f.mono_clock, f.verify, f.look)
    f.clear_raises = True
    L.start(_plan("A"), True)
    _run_pass(f, L, 6)
    assert L.shown()["worker"] == "clear_failed"
    f.clear_raises = False
    L.stop("paused")
    _run_pass(f, L, 200)
    assert L.shown()["worker"] == "ok"


def test_a_clean_pass_after_a_hiccup_does_not_take_the_word_back_to_ok_while_the_foreign_server_stands():
    f = Fake()
    f.look_answer = ("foreign", [])
    L = _Launcher(f.start_server, f.end_server, f.server_gone, f.clear, f.clock, f.mono_clock, f.verify, f.look)
    real_look = L._look
    raised = {"n": 0}

    def look_once_fails():
        if raised["n"] == 0:
            raised["n"] = 1
            raise OSError("one pass fails")
        return real_look()
    L._look = look_once_fails
    _run_pass(f, L, 1)
    assert L.shown()["worker"] == "worker_failed", "the failing pass shows its word"
    _run_pass(f, L, 2)
    assert L.shown()["worker"] == "foreign_server_left_alone", "the foreign server still stands: not ok"


def test_a_failed_handle_release_is_one_log_line_with_no_word_and_the_next_start_goes_ahead(caplog):
    import logging
    f = Fake()

    def bad_release(h):
        raise OSError("the close failed")
    L = _Launcher(f.start_server, f.end_server, f.server_gone, f.clear, f.clock, f.mono_clock, f.verify, f.look,
                  release=bad_release)
    with caplog.at_level(logging.WARNING, logger="meshembed.win_launch_worker"):
        L.start(_plan("A"), True)
        _run_pass(f, L, 4)
        L.stop("paused")
        _run_pass(f, L, 40)
    lines = [r for r in caplog.records if "handle release failed" in r.getMessage()]
    assert len(lines) == 1 and "OSError" in lines[0].getMessage() and "close failed" not in lines[0].getMessage()
    assert L.shown()["worker"] == "ok", "no word for a failed close"
    L.start(_plan("B"), True)
    _run_pass(f, L, 6)
    assert L.running() == "B", "the next start goes ahead"


def test_a_maybe_running_error_from_the_start_sends_the_worker_back_to_its_first_breath_before_any_start():
    f = Fake()

    def start_maybe_running(plan, still):
        raise type("Maybe", (Exception,), {"word": "server_not_started", "maybe_running": True})("may run")
    L = _Launcher(start_maybe_running, f.end_server, f.server_gone, f.clear, f.clock, f.mono_clock, f.verify, f.look)
    L.start(_plan("A"), True)
    L.run_pass()                                          # the first breath
    L.run_pass()                                          # the wish is taken and the start begins
    L.run_pass()                                          # the start raises with maybe_running: checked right after it
    assert L._breath_done is False and "server_not_started" in L._blocks, "the first breath is to run again before any start"
    assert L.shown()["last"]["result"] == "refused:server_not_started"


# auditor-3 03:07:33Z: a write of the number that fails is worker_failed, never plan_replayed; only a replay is plan_replayed.
def test_a_failed_write_of_the_number_is_worker_failed_and_nothing_starts():
    f = Fake()

    def take(plan, kind):
        raise OSError(28, "no space left on device")
    L = _L_take(f, take)
    L.start(_plan("A"), True)
    _run(f, L, 6)
    assert f.started == [] and L.shown()["last"]["result"] == "refused:worker_failed"


def test_a_replay_of_the_number_is_plan_replayed():
    f = Fake()

    def take(plan, kind):
        raise RuntimeError("plan_replayed")
    L = _L_take(f, take)
    L.start(_plan("A"), True)
    _run(f, L, 6)
    assert f.started == [] and L.shown()["last"]["result"] == "refused:plan_replayed"


def test_a_written_number_lets_the_start_go_on():
    f = Fake()
    written = []

    def take(plan, kind):
        written.append((plan["plan_id"], kind))
    L = _L_take(f, take)
    L.start(_plan("A"), True)
    _run(f, L, 6)
    assert ("A", "start") in written and len(f.started) == 1


# auditor MAIN 05:28:52Z, 2: an error nobody expected leaves one line with its TYPE and its PLACE in our code, never its text.
def test_an_unexpected_start_error_logs_its_type_and_place_and_not_its_text(caplog):
    import logging
    f = Fake()

    def boom(plan, still):
        raise ValueError("C:\\Users\\Someone Named Here\\secret.gguf")
    f.start_server = boom
    L = _L_take(f, lambda plan, kind: None)
    caplog.set_level(logging.WARNING, logger="meshembed.win_launch_worker")
    L.start(_plan("A"), True)
    _run(f, L, 6)
    lines = [r.getMessage() for r in caplog.records if r.name == "meshembed.win_launch_worker"]
    assert any(m.startswith("start failed: ValueError at win_launch_worker.py:") for m in lines), lines
    joined = " ".join(lines)
    assert "Someone" not in joined and "secret" not in joined and "Users" not in joined
    assert L.shown()["last"]["result"] == "refused:other"


# auditor MAIN 05:30:36Z: the look's errors reach the pass line; one line for the same type at the same place, not one per pass.
def test_a_failed_look_logs_one_line_and_not_one_per_pass(caplog):
    import logging
    from meshembed_node import win_launch_worker as WW
    WW._LOGGED_AT.clear()
    f = Fake()

    def look_raises():
        raise OSError("CreateToolhelp32Snapshot")
    f.look = look_raises
    L = _L_take(f, lambda plan, kind: None)
    caplog.set_level(logging.WARNING, logger="meshembed.win_launch_worker")
    for _ in range(10):
        L.run_pass()
    lines = [r.getMessage() for r in caplog.records if r.name == "meshembed.win_launch_worker" and "pass failed" in r.getMessage()]
    assert len(lines) == 1, lines
    assert lines[0].startswith("pass failed: OSError at win_launch_worker.py:")
    assert "CreateToolhelp32Snapshot" not in lines[0]
