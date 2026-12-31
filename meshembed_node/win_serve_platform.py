"""The Windows serve adapter: the ServePlatform for Windows over the launcher's worker (win_launch_worker.py).

Not wired: why_off stays serve_linux_only on Windows until the certified server's rows, the installer and both GOs
(auditor-3 22:25:35Z). Nothing here runs on a computer yet.

Rules (auditor-3 22:25:35Z, six lines): start and renew get an envelope, verified here; the nonce store is the real
one, consumed once right before the start; a renewal is pre-checked without consuming, and consumed only when the
worker accepted it; last_result is the worker's record, or the adapter's own refusal; connect refuses until the
output keeper has stopped keeping; health waits at most two seconds; one daemon thread runs run_pass; an error
outside run_pass ends the serving with a word."""
import threading
import time
from typing import Any, Callable, Dict, Optional

from . import serve_plan as SP
from .win_launch_words import REFUSAL_WORDS, STOP_WORDS, WORKER_WORDS

HEALTH_WAIT_S = 2.0
THREAD_TICK_S = 0.5
RENEW_FIELDS = ("node_id", "model_sha", "draft_sha", "ctx", "slots")     # as serve_launch.RENEW_FIELDS
ID_RE = SP._ID                                                             # the plan id form the verifier accepts


class _NoNonces:
    """The renewal pre-check must not consume the nonce (a refused renewal falls back to a start of the same plan)."""

    def seen(self, nonce: str, now: float) -> bool:
        return False

    def remember(self, nonce: str, expires_at: int, now: float) -> None:
        return None


class ReadOnlyNonces:
    """The pre-check's view of THE number store (b3): 'seen' is answered from the store, and nothing is written. The take
    (number_writer) is the one that writes, on the same store: a used plan is refused by the pre-check and by the take."""

    def __init__(self, store: Any) -> None:
        self._store = store

    def seen(self, nonce: str, now: float) -> bool:
        return self._store.seen(nonce, now)

    def remember(self, nonce: str, expires_at: int, now: float) -> None:
        return None


def renew_same(new: Dict[str, Any], cur: Dict[str, Any]) -> bool:
    """The worker's check for a renewal: the same five fields as the Linux launcher compares."""
    return all(new.get(k) == cur.get(k) for k in RENEW_FIELDS)


def _word(message: str) -> str:
    return message if message in REFUSAL_WORDS else "plan_refused"


def _plan_id_of(envelope: Any) -> Optional[str]:
    """As serve_launch._request_plan_id: the envelope is {"plan": body, "sig", "kid"}; the id only in the verifier's form."""
    env = envelope if isinstance(envelope, dict) else None
    body = env.get("plan") if env is not None else None
    pid = body.get("plan_id") if isinstance(body, dict) else None
    return pid if isinstance(pid, str) and ID_RE.fullmatch(pid) else None


def number_writer(store: Any, clock: Callable[[], float] = time.time) -> Callable[[Dict[str, Any], str], None]:
    """THE one place that writes a plan's number (auditor MAIN 16:25:58Z, 6; auditor-3 16:26:42Z, 6): the real store, as on
    Linux (split_plan_verify.NonceStore). A number already seen raises; otherwise it is remembered. The wiring hands the
    store to this function only."""
    def take(plan: Dict[str, Any], kind: str) -> None:
        now = clock()
        nonce = plan["nonce"]
        if store.seen(nonce, now):
            raise RuntimeError("plan_replayed")
        store.remember(nonce, int(plan["expires_at"]), now)
    return take


class WinServePlatform:
    def __init__(self, launcher: Any, node_id: str, *, present: bool = False, verify: Optional[Callable[..., Dict[str, Any]]] = None,
                 health_probe: Optional[Callable[[float], bool]] = None,
                 connector: Optional[Callable[[float], Any]] = None, nonces_view: Any = None) -> None:
        self._view = nonces_view if nonces_view is not None else _NoNonces()   # the pre-check's view of the one store (b3)
        self._l = launcher
        self._nid = node_id
        self._present = present
        self._verify = verify or (lambda env, nonces, now: SP.verify_serve_plan(env, node_id, now=now, nonces=nonces))
        self._health_probe = health_probe
        self._connector = connector
        self._refusal: Optional[Dict[str, Any]] = None
        self._seen_at_refusal: Any = None
        self._halt = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._failure: Optional[str] = None

    def present(self) -> bool:
        return self._present and self._failure is None

    def _set_word(self, result: str, now: float, pid: Optional[str]) -> None:
        """The one place that sets an adapter word: the word AND the worker's record as it was then (auditor MAIN 19:52:43Z)."""
        self._refusal = {"result": result, "at": int(now), "plan_id": pid}
        self._seen_at_refusal = self._l.shown().get("last")      # the worker's record as it was when this word was made

    def _refuse(self, word: str, now: float, pid: Optional[str]) -> None:
        self._set_word(f"refused:{word}", now, pid)

    def start(self, envelope: Any) -> None:
        now = time.time()
        pid = _plan_id_of(envelope)
        if self._failure is not None:                  # the loop has died: a start would go into the void
            self._refuse("worker_failed", now, pid)
            return
        try:
            plan = self._verify(envelope, self._view, now)            # pre-check only: no number is used up here
        except Exception as ex:                                        # noqa: BLE001 -- by its word, never its text
            self._refuse(_word(str(ex)), now, pid)
            return
        self._refusal = None
        self._l.start(plan, True)

    def renew(self, envelope: Any) -> bool:
        now = time.time()
        pid = _plan_id_of(envelope)
        if self._failure is not None:
            self._refuse("worker_failed", now, pid)
            return False
        try:
            plan = self._verify(envelope, self._view, now)            # pre-check: no consumption
        except Exception:                                              # noqa: BLE001
            self._refuse("renewal_not_verified", now, pid)
            return False
        if not self._l.renew(plan, True):                              # the worker compares with the plan that runs
            return False
        self._refusal = None                                           # an old refusal does not outlive a good renewal
        return True

    def stop(self, reason: str) -> None:
        self._l.stop(reason if reason in STOP_WORDS else "other")

    def running(self) -> Optional[str]:
        return self._l.running()

    def last_result(self) -> Any:
        worker_last = self._l.shown().get("last")
        if self._refusal is not None and worker_last is self._seen_at_refusal:
            return dict(self._refusal)                 # no newer word from the worker: our refusal is the latest
        self._refusal = None                           # the worker has shown something newer: it counts
        return worker_last

    def health(self) -> bool:
        if self._health_probe is None or not self._l.kept():         # yes only once the worker has let the output go (auditor MAIN 19:29:11Z)
            return False
        try:
            return bool(self._health_probe(HEALTH_WAIT_S))
        except Exception:                                              # noqa: BLE001
            return False

    def connect(self, timeout: float) -> Any:
        if self._connector is None or not self._l.kept():     # the worker's own mark, for the server that runs
            raise RuntimeError("refused:not_ready")
        return self._connector(timeout)

    def start_thread(self) -> None:
        self._thread = threading.Thread(target=self._loop, name="win-serve-launcher", daemon=True)
        self._thread.start()

    def halt(self) -> None:
        """Ends the serving: the server is asked to stop, and the loop drains it before it exits."""
        self._l.stop("shutdown")
        self._halt.set()

    def failure(self) -> Optional[str]:
        return self._failure

    def _drain(self) -> None:
        """The server ends however the loop ends: stop asked, passes until running is empty, a word left behind."""
        try:
            self._l.stop("worker_failed" if self._failure else "shutdown")
        except Exception:                                              # noqa: BLE001
            pass
        for _ in range(40):                           # up to about 20 s: half a second between the passes
            if not self._l.has_server():              # the worker's own answer: the server is seen gone, not just ending
                break
            try:
                self._l.run_pass()
            except Exception:                                          # noqa: BLE001
                pass
            time.sleep(0.5)
        if self._l.has_server() or self._failure:      # a server the drain could not end, or a dead loop: a word says so
            self._set_word("stopped:worker_failed", time.time(), None)

    def _loop(self) -> None:
        try:
            while not self._halt.is_set():
                self._l.run_pass()
                self._halt.wait(THREAD_TICK_S)
        except BaseException:                                          # noqa: BLE001 -- the loop is dead: the server is ended, with a word
            self._failure = "serve_thread_failed"
        finally:
            self._drain()
