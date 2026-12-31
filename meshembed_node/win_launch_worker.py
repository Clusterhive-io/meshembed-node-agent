"""The Windows launcher's worker (developer2, 2026-12-27), rev 4, after auditor-3 (22:09:41Z), auditor MAIN (22:09:38Z).

One worker thread owns the server. The duty leaves wishes and returns at once.
- wishes: a stop (with its reason) and the newest plan wanted; a stop empties the plan slot.
- the server record (_cur) is owned from the start until it is seen gone; while an end is going, running() is empty.
- blocks: a dict of reasons that stop a start, each with the time it began. ONE place (_settle) asks, every pass, whether each
  reason still stands, and lifts it when it does not:
    server_not_started      an end not seen gone, or a start that gave no handle (asked again: an end every 15 s; the first
                            breath once more for a start without a handle)
    foreign_server_left_alone  the first breath found a foreign or unreadable server (asked again at most once a minute)
    rights_not_removed      a link on the way, or a clearing that raised (the clearing is tried again at most once a minute)
  Entries left by the clearing are NOT a block: one clearing is tried before a start, then the start goes.
- a start that waits for a block is recorded ONCE with its own plan number (refused:<word>), at the first refusal.
- the clearing is owed after an end and at the first breath (always once); never twice a second.
- the first breath runs at the first pass and again after a worker failure.
"""
from __future__ import annotations

import logging
import os
import threading
import time
from typing import Any, Callable, Dict, Optional

from meshembed_node import win_launch_watch as WT

CLEARING_BUDGET_S = 30.0
MIN_REMAINING_S = 60                      # as serve_duty.py
END_ASK_EVERY_S = 15.0
LOOK_EVERY_S = 60.0
CLEAR_EVERY_S = 60.0
# the closed lists live in win_launch_words.py (one place, checked against the code by a test)
from meshembed_node.win_launch_words import REFUSAL_WORDS, STOP_WORDS, WORKER_WORDS

_log = logging.getLogger("meshembed.win_launch_worker")


def _place_of(ex: BaseException) -> str:
    """The last frame inside our package: file and line (never the error's text, which can hold a path with a person's name)."""
    import traceback
    place = "outside our code"
    for frame in traceback.extract_tb(ex.__traceback__):
        if "meshembed_node" in frame.filename.replace("\\", "/"):
            place = f"{os.path.basename(frame.filename)}:{frame.lineno}"
    return place


_LOGGED_AT: Dict[Any, float] = {}
FAILURE_LOG_EVERY_S = 600.0


def _log_failure(what: str, ex: BaseException) -> None:
    """One line, with the type and the place in our code: a failure nobody expected leaves a trace (auditor MAIN 05:28:52Z, 2).
    The same type at the same place is written at most once in ten minutes: a pass that fails every time does not flood the log
    (auditor MAIN 05:30:36Z)."""
    place = _place_of(ex)
    key = (what, type(ex).__name__, place)
    now = time.monotonic()
    last = _LOGGED_AT.get(key)
    if last is not None and now - last < FAILURE_LOG_EVERY_S:
        return
    _LOGGED_AT[key] = now
    _log.warning("%s failed: %s at %s", what, type(ex).__name__, place)


def _refusal_word(ex: BaseException) -> str:
    word = getattr(ex, "word", "other")
    return word if word in REFUSAL_WORDS else "other"


def _stop_word(reason: str) -> str:
    return reason if reason in STOP_WORDS else "other"


def _take_refusal(ex: BaseException) -> str:
    """Only a replay is 'plan_replayed'. The server counts no back-off for plan_replayed (serve_warmset.py), so a failed write must
    never get that word: it would send a new plan again and again. A failed write (a full disk, a folder that cannot be written)
    is worker_failed, with its cause named (auditor-3 03:07:33Z; auditor MAIN 04:02:17Z, 7)."""
    if isinstance(ex, RuntimeError) and str(ex) == "plan_replayed":
        return "refused:plan_replayed"
    return "refused:worker_failed"


class NotWanted(Exception):
    """Raised by start_server when a stop came while it worked: the start is not refused, nothing is blocked."""


class Launcher:
    def __init__(self, start_server: Callable[[Dict[str, Any], Callable[[], bool]], Any],
                 end_server: Callable[[Any], None], server_gone: Callable[[Any], bool],
                 clear: Callable[[float], Dict[str, Any]], clock: Callable[[], float], mono: Callable[[], float],
                 verify_renewal: Callable[[Dict[str, Any], Dict[str, Any]], bool],
                 first_breath_look: Callable[[], tuple], release: Optional[Callable[[Any], None]] = None,
                 take_number: Optional[Callable[[Dict[str, Any], str], None]] = None,
                 health: Optional[Callable[[Any], bool]] = None,
                 stop_keeping: Optional[Callable[[Any], None]] = None, start_rate: Any = None) -> None:
        self._health = health
        self._rate = start_rate                       # the start rate (win_launch_rate.StartRate); build_launcher requires it
        self._stop_keeping = stop_keeping
        if take_number is None:                       # a protection that is off when forgotten is not allowed (auditor MAIN 16:25:58Z, 1)
            raise ValueError("take_number is required: a plan is not taken without its number written")
        self._take = take_number                      # the number of a plan is written here, when the plan is really taken
        self._release = release                       # gives a server's handles back once it is seen gone (auditor-3 22:28:47Z, 6)
        self._start_server, self._end_server = start_server, end_server
        self._server_gone, self._clear = server_gone, clear
        self._clock, self._mono = clock, mono
        self._verify_renewal, self._look = verify_renewal, first_breath_look
        self._lock = threading.Lock()
        self._stop: Optional[str] = None
        self._want: Optional[tuple] = None
        self._cur: Optional[Dict[str, Any]] = None
        self._blocks: Dict[str, float] = {}           # reason -> the time it began
        self._owed_clear = False
        self._breath_done = False
        self._look_at: Optional[float] = None
        self._clear_at: Optional[float] = None
        self._refused_for: Optional[str] = None       # the plan number already recorded as refused
        self._used: set = set()
        self._shown: Dict[str, Any] = {"running": None, "last": None, "worker": "ok", "rights": "ok"}

    # ---- the duty's calls: leave a wish and return
    def start(self, plan: Dict[str, Any], verified: bool) -> bool:
        if not verified:
            return False
        with self._lock:
            self._want = ("start", plan)
        return True

    def renew(self, plan: Dict[str, Any], verified: bool) -> bool:
        if not verified or not self.still_wanted():
            return False
        with self._lock:
            self._want = ("renew", plan)
        return True

    def stop(self, reason: str) -> None:
        with self._lock:
            if self._stop is None:
                self._stop = reason
            self._want = None

    def has_server(self) -> bool:
        """True while the worker holds any server record: running, or ending and not yet seen gone (not the shown word)."""
        with self._lock:
            return self._cur is not None

    def kept(self) -> bool:
        """True when the current running server's output has been let go (its own mark, made new at each start)."""
        with self._lock:
            return self._cur is not None and self._cur["state"] == "running" and bool(self._cur.get("kept"))

    def still_wanted(self) -> bool:
        with self._lock:
            return self._stop is None

    def running(self) -> Optional[str]:
        with self._lock:
            return self._shown["running"]

    def shown(self) -> Dict[str, Any]:
        with self._lock:
            return dict(self._shown)

    def _show(self, **kw: Any) -> None:
        with self._lock:
            self._shown.update(kw)

    # ---- the one place that asks whether each block still stands, and lifts it when it does not
    def _settle(self, now: float) -> None:
        if "server_not_started" in self._blocks and self._cur is None and self._breath_done:
            del self._blocks["server_not_started"]    # a start that gave no handle: the first breath has answered since
        if "foreign_server_left_alone" in self._blocks and (self._look_at is None or now - self._look_at >= LOOK_EVERY_S):
            self._look_at = now
            kind, all_gone, _items = self._look_and_end()
            if kind == "none" or (kind == "ours" and all_gone):
                del self._blocks["foreign_server_left_alone"]
                self._breath_done = True
                self._owed_clear = True
            elif not all_gone:
                self._block("server_not_started", now)        # ours not seen gone: no start until it is
            else:
                self._blocks.pop("server_not_started", None)
        if "rights_not_removed" in self._blocks and (self._clear_at is None or now - self._clear_at >= CLEAR_EVERY_S):
            self._owed_clear = True                   # the clearing is tried again, at most once a minute

    def _block(self, word: str, now: float) -> None:
        self._blocks.setdefault(word, now)

    # ---- the worker: one pass
    def tick(self) -> None:
        now, mono = self._clock(), self._mono()
        self._settle(now)
        if not self._breath_done:
            self._first_breath(now)
            return
        if self._cur is not None and self._cur["state"] == "ending":
            self._finish_end(now)
            return
        if self._owed_clear:
            self._do_clear(now)
            return
        with self._lock:
            stop, want = self._stop, self._want
        if stop is not None and self._cur is not None:
            with self._lock:
                self._stop = None
            self._end(stop, now)
            return
        if self._cur is not None and self._cur["state"] == "running":
            if self._server_gone(self._cur["handle"]):
                self._end("server_ended", now)
                return
            if self._cur["watch"].due(now, mono):
                self._end("plan_expired", now)
                return
        if stop is not None:
            with self._lock:
                self._stop = None
            self._show(last={"result": f"stopped:{_stop_word(stop)}", "at": int(now), "plan_id": None})
            return
        if self._cur is not None and self._cur["state"] == "running" and not self._cur.get("kept") \
                and self._health is not None:
            # the output mark belongs to this server: stop_keeping once it answers its health, asked again until it has
            try:
                ok = bool(self._health(self._cur["handle"]))
            except Exception:                         # noqa: BLE001 -- not answering yet: asked again at the next pass
                ok = False
            if ok:
                try:
                    if self._stop_keeping is not None:
                        self._stop_keeping(self._cur["handle"])
                    self._cur["kept"] = True
                except Exception:                     # noqa: BLE001 -- the mark stays unset; asked again at the next pass
                    pass
        if want is None:
            return
        kind, plan = want
        if kind == "start" and self._cur is not None and self._cur["state"] == "running" \
                and self._cur["plan_id"] == plan["plan_id"]:
            self._clear_want(want)                    # the plan that runs is asked for again: nothing to do
            return
        if kind == "renew" and self._cur is not None and self._cur["state"] == "running":
            self._clear_want(want)
            self._renew(plan, now, mono)
            return
        if self._cur is not None:                     # another plan: the old one ends and is cleared; the start stays wanted
            self._end("replaced", now)
            return
        self._begin(plan, now, mono, want)

    def _refuse_once(self, pid: str, word: str, now: float) -> None:
        if self._refused_for == pid:
            return
        self._refused_for = pid
        self._show(last={"result": f"refused:{word}", "at": int(now), "plan_id": pid})

    # ---- the first breath, once; again after a worker failure or a start that gave no handle
    def _maybe_running_look(self, ex: BaseException, now: float) -> None:
        """A start's error that says a thing may still run (start_server's maybe_running): the first breath runs once more
        before any start, as for a start without a handle. The refusal's own word stays as it is (auditor-3 00:17:52Z, 2)."""
        if getattr(ex, "maybe_running", False):
            self._breath_done = False
            self._look_at = None
            self._block("server_not_started", now)

    def _take_back_trouble(self) -> None:
        """The word of trouble follows the grounds that still stand: the foreign block first, then a rights block (clear_failed),
        and only when neither stands "ok". A word is never taken back to ok while a ground stands (auditor-3 23:12:39Z)."""
        word = self._shown.get("worker")
        if word not in ("worker_failed", "clear_failed", "foreign_server_left_alone"):
            return
        if "foreign_server_left_alone" in self._blocks:
            target = "foreign_server_left_alone"
        elif "rights_not_removed" in self._blocks:
            target = "clear_failed"
        else:
            target = "ok"
        if word != target:
            self._show(worker=target)

    def _look_and_end(self):
        """THE one place that looks and acts on the answer (auditor MAIN and auditor-3 23:08:37Z, 23:08:38Z): look; end every
        item of ours, whatever the word; ask whether each is gone; release every item once, gone or not (the next look opens its
        own handles). Returns (kind, all_gone, items). Both callers only decide what the answer means for block, breath, clearing."""
        kind, items = self._look()
        items = list(items or [])
        for o in items:
            try:
                self._end_server(o)
            except Exception:                         # noqa: BLE001
                pass
        all_gone = True
        for o in items:
            try:
                if not self._server_gone(o):
                    all_gone = False
            except Exception:                         # noqa: BLE001 -- a question that cannot be asked is not "gone"
                all_gone = False
        if self._release is not None:
            for o in items:
                try:
                    self._release(o)
                except Exception:                     # noqa: BLE001 -- once; the next look opens its own
                    pass
        return kind, all_gone, items

    def _first_breath(self, now: float) -> None:
        if self._look_at is not None and now - self._look_at < LOOK_EVERY_S:
            return
        self._look_at = now
        kind, all_gone, items = self._look_and_end()
        if kind == "none":
            self._breath_done = True
            self._owed_clear = True                   # the clearing always runs once: leftovers from a power cut
            self._blocks.pop("foreign_server_left_alone", None)
            return
        if kind == "ours":
            if all_gone:
                self._breath_done = True
                self._owed_clear = True
                self._blocks.pop("foreign_server_left_alone", None)
            else:
                self._block("server_not_started", now)
            return
        if not all_gone:
            self._block("server_not_started", now)    # what is proved ours is not gone yet: no start until it is
        self._block("foreign_server_left_alone", now)   # foreign or not readable: nothing cleared, no start
        self._show(worker="foreign_server_left_alone")
        with self._lock:
            want = self._want
        if want is not None and want[0] == "start":     # the start that waits is recorded once, with its own number
            self._refuse_once(want[1]["plan_id"], "foreign_server_left_alone", now)

    def _clear_want(self, want: tuple) -> None:
        # empty the wish only if it is still the one that was read: a newer wish left meanwhile stays
        with self._lock:
            if self._want is want:
                self._want = None

    def _begin(self, plan: Dict[str, Any], now: float, mono: float, want: tuple) -> None:
        pid = plan["plan_id"]
        if self._blocks:                              # every start passes here, whatever its name (a renewal with no server too)
            self._refuse_once(pid, min(self._blocks, key=self._blocks.get), now)
            return                                    # the want stays: asked again at each pass
        if self._rate is not None and self._rate.wait_left(now) > 0:
            self._refuse_once(pid, "start_rate_limited", now)   # b3 (20:24:02Z, 1): a wait, not a loss: the wish stays, the number is not taken
            return
        self._clear_want(want)
        self._refused_for = None
        if plan["expires_at"] - now < MIN_REMAINING_S:
            self._show(last={"result": "refused:plan_expires_too_soon", "at": int(now), "plan_id": pid})
            return
        if pid in self._used:
            self._show(last={"result": "refused:plan_replayed", "at": int(now), "plan_id": pid})
            return
        if self._take is not None:                    # written right before the start; a failed write = no start
            try:
                self._take(plan, "start")
            except Exception as ex:                   # noqa: BLE001
                if _take_refusal(ex) == "refused:worker_failed":
                    _log_failure("number", ex)        # a number that could not be written: named, with its place (05:30:36Z)
                self._show(last={"result": _take_refusal(ex), "at": int(now), "plan_id": pid})
                return
        if self._rate is not None:                    # the stamp goes with the start, after the number is taken
            try:
                self._rate.stamp(now)
            except OSError as ex:
                _log_failure("number", ex)
                self._show(last={"result": "refused:worker_failed", "at": int(now), "plan_id": pid})
                return
        self._used.add(pid)
        rec = {"handle": None, "watch": WT.Watch(plan["expires_at"], now, mono), "plan_id": pid, "state": "starting",
               "plan": plan}
        self._cur = rec
        try:
            handle = self._start_server(plan, self.still_wanted)
        except NotWanted as ex:                       # a stop came while the start worked: no refusal, no block; the stop has its word
            self._cur = None
            self._owed_clear = True                   # what the start made is cleared at the next pass
            self._maybe_running_look(ex, now)
            return
        except Exception as ex:                       # noqa: BLE001 -- recorded by its word, never its text
            self._cur = None
            self._owed_clear = True                   # folders the start may have made are cleared too (auditor MAIN 18:31:53Z, 2)
            if _refusal_word(ex) == "other":
                _log_failure("start", ex)                 # the type and the place in our code; never the text
            self._show(last={"result": f"refused:{_refusal_word(ex)}", "at": int(now), "plan_id": pid})
            self._maybe_running_look(ex, now)
            return
        if handle is None:                            # nothing is known to run: the first breath once more, then free
            self._cur = None
            self._breath_done = False
            self._look_at = None                      # the first breath runs again at the next pass
            self._block("server_not_started", now)
            self._show(last={"result": "refused:server_not_started", "at": int(now), "plan_id": pid})
            return
        rec["handle"] = handle
        try:
            if plan["expires_at"] - self._clock() < MIN_REMAINING_S:
                self._end("plan_expired", now)
                return
            rec["state"] = "running"
            self._show(running=pid, last={"result": f"started:{pid}", "at": int(now), "plan_id": pid})
        except Exception as ex:                       # noqa: BLE001 -- any error after the start ends the server
            _log_failure("pass", ex)
            self._end("worker_failed", now)

    def _renew(self, plan: Dict[str, Any], now: float, mono: float) -> None:
        cur = self._cur
        if not self._verify_renewal(plan, cur["plan"]):
            self._show(last={"result": "refused:renewal_not_verified", "at": int(now), "plan_id": cur["plan_id"]})
            return
        if plan["plan_id"] == cur["plan_id"] and plan["expires_at"] == cur["plan"]["expires_at"]:
            return                                    # the plan that runs, the same expiry: nothing to do, no number
        if not cur["watch"].can_renew(plan["expires_at"], now, mono, verified=True):
            self._show(last={"result": "refused:renewal_not_verified", "at": int(now), "plan_id": cur["plan_id"]})
            return                                    # a no of the clock gets its word, and no number is used up
        if self._take is not None:                    # the renewal is written when it is really taken; a failed write = nothing moves
            try:
                self._take(plan, "renew")
            except Exception as ex:                   # noqa: BLE001
                if _take_refusal(ex) == "refused:worker_failed":
                    _log_failure("number", ex)        # a number that could not be written: named, with its place (05:30:36Z)
                self._show(last={"result": _take_refusal(ex), "at": int(now), "plan_id": cur["plan_id"]})
                return
        if cur["watch"].renew(plan["expires_at"], now, mono, verified=True):
            self._used.add(plan["plan_id"])
            cur["plan_id"], cur["plan"] = plan["plan_id"], plan
            self._show(running=plan["plan_id"])

    def _end(self, reason: str, now: float) -> None:
        cur = self._cur
        cur["state"] = "ending"
        cur["asked_at"] = now
        self._show(running=None)                      # empty from the moment the end begins
        self._show(last={"result": f"stopped:{_stop_word(reason)}", "at": int(now), "plan_id": cur["plan_id"]})
        self._ask_end(now)
        self._finish_end(now)

    def _ask_end(self, now: float) -> None:
        cur = self._cur
        cur["asked_at"] = now
        try:
            self._end_server(cur["handle"])
        except Exception:                             # noqa: BLE001 -- the reason is the block; the next ask comes at 15 s
            pass

    def _finish_end(self, now: float) -> None:
        cur = self._cur
        try:
            gone = cur["handle"] is None or self._server_gone(cur["handle"])
        except Exception:                             # noqa: BLE001 -- asked again at the next pass
            gone = False
        if not gone:
            self._block("server_not_started", now)    # the handle is kept; nothing cleared; no start
            if now - cur.get("asked_at", float("-inf")) >= END_ASK_EVERY_S:   # never asked: ask now
                self._ask_end(now)
            return
        if self._release is not None:
            h, cur["handle"] = cur["handle"], None    # out of the record first: the handle is given once, never again
            try:
                self._release(h)
            except Exception as ex:                   # noqa: BLE001 -- a failed close: one log line with the name only; no word, no block (auditor-3 23:14:03Z)
                _log.warning("handle release failed: %s", type(ex).__name__)
        self._cur = None
        self._blocks.pop("server_not_started", None)  # seen gone settles every word about the end
        self._owed_clear = True

    def _do_clear(self, now: float) -> None:
        self._owed_clear = False
        self._clear_at = now
        self._show(rights="pending")
        try:
            res = self._clear(CLEARING_BUDGET_S)
        except Exception as ex:                       # noqa: BLE001 -- the word stays; nothing is started
            _log_failure("clearing", ex)
            self._block("rights_not_removed", now)
            self._show(rights="rights_not_removed", worker="clear_failed")
            return
        if res.get("link"):
            self._block("rights_not_removed", now)    # a link on the way: no start until a clearing goes through
            self._show(rights="rights_not_removed")
            return
        self._blocks.pop("rights_not_removed", None)  # the clearing went through: the block is lifted
        self._show(rights="rights_not_removed" if res.get("left") else "ok")

    # ---- a worker failure: the server is ended (if the record exists), the name is kept, the first breath runs again
    def run_pass(self) -> None:
        try:
            self.tick()
            self._take_back_trouble()                 # a pass without failure and with no cause left: the word goes back to "ok" (auditor MAIN 23:11:03Z)
        except Exception as ex:                       # noqa: BLE001 -- the type and the place only, never the text
            _log_failure("pass", ex)                  # the look's errors reach here too (auditor MAIN 05:30:36Z)
            self._show(worker="worker_failed")
            cur = self._cur
            if cur is not None and cur.get("handle") is not None:
                self._show(running=None)              # empty from the moment the end begins, as _end does
                cur["state"] = "ending"
                cur["asked_at"] = self._clock()
                try:
                    self._end_server(cur["handle"])
                except Exception:                     # noqa: BLE001
                    pass
                # the record stays at "ending": the next pass's _finish_end sees it gone, releases the handles, clears (auditor-3 16:26:42Z, 2)
            self._breath_done = False
            self._look_at = None
