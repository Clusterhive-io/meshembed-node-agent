"""OWNER-MEM, the loop part, step 1 (developer, 2026-12-26; auditor-3 14:03:12Z, point 3).

What this step does: a reader thread reads the free memory every READ_S seconds, feeds the pure rule (owner_memory.py),
and keeps one state: acting or not. While acting, the worker's gate says `owner_memory` (no new work of any kind; what is
in hand finishes). One log line per act and per return.

What this step does NOT do yet (the next steps, in the auditor's order): the embedding model's release and the need of
the smallest work (the need is 0 here, so the model comes back at the reserve), the chat model's stop by the duty's own
_stop under its lock, the split share's revoke file, the own_memory word, and the test with a false reader for each step.
"""
from __future__ import annotations

import logging
import threading
from pathlib import Path
from typing import Callable, Optional, Tuple

from . import membudget
from . import own_load as _own_load
from .owner_memory import GAP_S, OwnerMemoryRule, pressure_counts, reserve_mb

MIB = 1024.0 * 1024.0

log = logging.getLogger(__name__)
READ_S = 5.0
VMSTAT = Path("/proc/vmstat")

_lock = threading.Lock()
_state = {"acting": False, "rule": None, "rule_reserve": None, "last_pswpout": None, "plan_counted": None, "plan_done": set()}
_bound = {"encoder": None, "duty": None, "llm": None}
_chat = {"stopped": False}
_level2 = {"on": False}
LEVEL2_FRACTION = 0.75                       # auditor-3 (17:47:44Z, point 2): level 2 is three quarters of the reserve


def bind(encoder) -> None:
    """The worker's encoder, for the act's release and the need (step 2). Nothing else is reached through it."""
    _bound["encoder"] = encoder


def bind_llm(get_runner) -> None:
    """The worker's batch runner, by a getter (it is created on first use; None before). Level 1 gives its idle model back
    (OWNER-MEM, auditor-3 18:35:58Z point 1); a model in use is skipped and asked again at the next read."""
    _bound["llm"] = get_runner


def _llm_holds() -> bool:
    get = _bound["llm"]
    runner = get() if get is not None else None
    return bool(runner is not None and runner.holds_model())


def bind_duty(duty) -> None:
    """The serve duty, bound for the record only: the chat stops through the duty's own gate at level 2 (no stop of ours)."""
    _bound["duty"] = duty


def need_mb() -> float:
    """The need the rule takes back at: the smallest embedding model's files (what the machine would take back first),
    0 when no model is verified yet (step 2)."""
    enc = _bound["encoder"]
    sizes = getattr(enc, "_size_by_model", None) if enc is not None else None
    if not sizes:
        return 0.0
    return float(min(sizes.values())) / MIB


def release_for_owner() -> bool:
    """The act's first step: the embedding models not in use are given back (step 2), then the batch model not in use
    (OWNER-MEM point 1). Logged; a failure is a line. Returns True when something was given back."""
    released = False
    enc = _bound["encoder"]
    if enc is not None:
        try:
            if enc.release_unused("owner_memory"):
                log.warning("owner_memory.released embeddings reason=owner_memory")
                released = True
        except Exception as exc:
            log.error("owner_memory.release_failed %s", type(exc).__name__)
    get = _bound["llm"]
    runner = get() if get is not None else None
    if runner is not None:
        try:
            if runner.unload_for_owner():
                log.warning("owner_memory.released batch_model reason=owner_memory")
                released = True
        except Exception as exc:
            log.error("owner_memory.release_failed batch %s", type(exc).__name__)
    return released


def acting() -> bool:
    with _lock:
        return bool(_state["acting"])


def gated() -> bool:
    """Level 2 (auditor-3 17:47:44Z): the worker's gate says owner_memory only from here. Level 1 (acting, not gated) lets
    the embeddings go and refuses new models; the chat is not stopped by it."""
    with _lock:
        return bool(_level2["on"])


def room_allowed() -> bool:
    """Level 1: while an act lasts, no model is offered or loaded (the room question answers no)."""
    return not acting()


def _pswpout(path: Path = VMSTAT) -> Optional[int]:
    """Pages swapped out since boot (the kernel's counter), or None where it is not readable."""
    try:
        for line in path.read_text(encoding="ascii").splitlines():
            if line.startswith("pswpout "):
                return int(line.split()[1])
    except (OSError, ValueError):
        return None
    return None


def default_reader() -> Tuple[float, Optional[float], bool]:
    """(available MB, memory pressure 'some avg10' or None off Linux, swap going out since the last read).

    The computer's free memory ALONE (auditor-3 10:36:01Z): the owner's need is the machine's, not the agent's own limit (the
    limit is the agent's room, membudget.available_mb). A reading that fails RAISES: read_once logs it, and nothing else
    happens (no act, no count)."""
    import psutil
    avail = float(psutil.virtual_memory().available) / (1024 * 1024)
    press = membudget.pressure("memory")
    pressure = press.get("some_avg10") if press else None
    now = _pswpout()
    with _lock:
        last = _state["last_pswpout"]
        _state["last_pswpout"] = now
    swap_out = bool(now is not None and last is not None and now > last)
    return avail, pressure, swap_out


def tick(now: float, reader: Callable[[], Tuple[float, Optional[float], bool]], reserve_gb: Optional[float]) -> Optional[str]:
    """One read: feed the rule, move the state, log the act or the return. Returns the rule's word or None."""
    line = reserve_mb(reserve_gb)
    avail, pressure, swap_out = reader()
    with _lock:
        if _state["rule"] is None:
            # the pressure line only where /proc/pressure is read; one rule for the whole life of the process
            _state["rule"] = OwnerMemoryRule(line, pressure_line=pressure is not None)
        # auditor-3 (18:27:44Z, point 2): a changed reserve gives the SAME rule its new line; the act, the reads and the
        # count of ends stay (a new rule knew no act and would lock the machine out)
        _state["rule"].reserve_mb = line
        _state["rule_reserve"] = line
        rule = _state["rule"]
    with _lock:                                   # auditor-3 (18:32:04Z, line 1): a gap empties the count of reads too
        last = _state.get("last_t")
        if last is not None and now - last > GAP_S:
            _state["run"] = 0
        _state["last_t"] = now
    _plan_hold(now)                              # every read: a plan's load starts and ends where it happens
    result = rule.observe(now, avail, need_mb=need_mb(), pressure=pressure, swap_out=swap_out)
    if result == "act":
        with _lock:
            _state["acting"] = True
            _state["run"] = 0                    # the reads under three quarters, counted from the act on
        release_for_owner()                      # level 1: the embeddings first; nothing is offered or loaded now
        log.warning("owner_memory.act free_mb=%.0f reserve_mb=%.0f pressure=%s swap_out=%s ours=n/a others=n/a",
                    avail, line, pressure, swap_out)
    elif result is None and acting():
        if (_bound["encoder"] is not None and getattr(_bound["encoder"], "_cache", None)) or _llm_holds():
            release_for_owner()                  # a busy encoder or batch model is asked again at every read while the act lasts
        # level 2 (auditor-3 18:27:44Z, point 3): three reads running under three quarters of the reserve, counted from the
        # act on, or one read under half of it; a single dip does not send the chat away
        pending = _own_load.pending_any(now)  # our loads (model, batch, plan): five minutes at most, each on its own start
        # the same two tests as the act: the free figure, or THE pressure that counts (pressure, swapping, under twice the reserve)
        under = avail < LEVEL2_FRACTION * line or pressure_counts(avail, line, pressure, swap_out)
        with _lock:
            if pending:
                _state["run"] = 0                  # auditor-3 20:32:08Z, point 3: reads before the load do not count after it
            elif under:
                _state["run"] = _state.get("run", 0) + 1
            else:
                _state["run"] = 0                  # pressure gone and the free figure fine: the chat stays
        if (avail < 0.5 * line or (_state.get("run", 0) >= 3 and not pending)) and not gated():
            with _lock:
                _level2["on"] = True
            log.warning("owner_memory.gate free_mb=%.0f reserve_mb=%.0f (level 2: the chat leaves by the gate)", avail, line)
    elif result == "return":
        with _lock:
            _state["acting"] = False
            _level2["on"] = False
        log.warning("owner_memory.return free_mb=%.0f reserve_mb=%.0f", avail, line)
    return result


PLAN_HOLD_S = 300.0          # a serve plan's load is held five minutes from its first sight, once per plan id


def _plan_hold(now: float) -> None:
    """OWNER-MEM point 2 (auditor-3 02:07:18Z, point 1): a serve plan whose load is ours is held from its first sight, for at
    most PLAN_HOLD_S, once per plan id. The hold is keyed by the plan id in own_load (its own start), so it never moves the
    start of the other loads. It ends at the first of: the plan is no longer loading (a gate, a pause, its answer), the five
    minutes, or another plan taking its place. A plan that has ended is never held again."""
    duty = _bound["duty"]
    pid = None
    if duty is not None:
        try:
            pid = duty.loading_plan()
        except Exception as exc:  # a failed read changes nothing: the state stays as it was (auditor-3 10:19:36Z)
            log.error("owner_memory.plan_read_failed %s", type(exc).__name__)
            return
    with _lock:
        counted = _state.get("plan_counted")
        done = _state.setdefault("plan_done", set())
    if counted is not None and counted != pid:
        _own_load.release(counted)                  # its load is over (or it was replaced): the hold ends, for good
        done.add(counted)
        counted = None
    if pid is not None and pid not in done:
        if counted is None:
            _own_load.hold(pid, now)                # first sight of this plan's load
            counted = pid
        since = _own_load.held_since(pid)
        if since is not None and now - since >= PLAN_HOLD_S:
            _own_load.release(pid)                  # the five minutes are over: the count runs, and this plan is not held again
            done.add(pid)
            counted = None
    with _lock:
        _state["plan_counted"] = counted


def read_once(now: float, reader, reserve_gb) -> Optional[str]:
    """tick, but a failure is a line and not an end of the thread (the loop goes on)."""
    try:
        return tick(now, reader, reserve_gb)
    except Exception as exc:
        log.error("owner_memory.reader_failed %s", type(exc).__name__)
        return None


def loop(stop: threading.Event, reserve_gb_fn: Callable[[], Optional[float]],
         reader=default_reader, clock=None) -> None:
    """The thread: one read every READ_S seconds, independent of the poll and of any request."""
    import time as _time
    clk = clock or _time.monotonic
    while not stop.is_set():
        read_once(clk(), reader, reserve_gb_fn())
        stop.wait(READ_S)
