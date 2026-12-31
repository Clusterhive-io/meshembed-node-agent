"""S-D (docs/DESIGN_S_D_NODE_SERVE_DUTY_2026-10-27.md; auditor design GO 2026-10-27 19:53Z with SD-a..SD-d, SD-e
19:56Z): the daemon's serve duty. It wires the GO'd pieces together; it adds no new trust:

  - intake: on every SUCCESSFUL get_job response, its `serve_plans` (signed envelopes) are pre-checked with
    serve_plan.verify_serve_plan (the ROOT launcher re-verifies everything anyway). At most ONE plan is active. A
    response WITHOUT the key, or one that no longer lists the active plan, means REVOKED: stop. A failed or
    unreachable get_job changes nothing by itself; the backend hands out a request only on a live plan (s1).
  - start: the plan's model (and draft) are staged by sha in ~/.meshembed/serve-models (a copy of the daemon's
    sha-verified weights, one link), then {"action": "start", "plan": envelope} is written to the request file the
    ROOT launcher acts on (meshembed-serve-launch.path). At most one start request per START_BACKOFF_S.
  - ready (hardware_info.serve): true ONLY with an active unexpired verified plan AND the unit answering on its
    socket AND no gate reason AND not paused. Never assumed from a written request. The backend treats it as a
    claim (SD-d): it routes only on a live signed plan.
  - stop (P3-4, the unit STOPPED, not ignored): on pause, any gate reason, expiry, revoke or shutdown, a stop request
    is written (serve_client.request_stop), ready goes false and polling stops. The root side also stops the unit
    when the daemon itself stops or the pause marker exists (SD-e: BindsTo + ConditionPathExists drop-in, the
    launcher's own pause refusal).
  - after a stop, the same plan cannot start again (the launcher remembers each plan nonce until expiry); the node
    waits for its next plan. That is availability, never safety.
Logs carry codes and counts only, never a prompt, a completion or a socket payload.
"""
from __future__ import annotations

import json
import logging
import os
import re
import stat
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import serve_client as SC
from .serve_platform import (
    HEALTH_TIMEOUT_S,
    LAUNCH_PATH_UNIT,
    LinuxServePlatform,
    REQUEST,
    RUNNING,
    STAGING,
    _write_request,
    launcher_running_plan,
    linux_unit_ok,
    socket_ok,
)
from . import serve_plan as SP
from . import stage_pace as SPACE

log = logging.getLogger("meshembed.serve_duty")

MIN_REMAINING_S = 60          # as the launcher: a plan with less left is stopped, never started
START_BACKOFF_S = 60          # SD-a, daemon side (the launcher enforces its own)
IDLE_SLEEP_S = 5.0
LEFTOVER_STOP_S = 30          # Q-1: with no active plan but a unit the launcher started, a STOP is re-written this often
RENEW_WAIT_S = 90             # RENEW-1: a renewal the launcher has not taken by then falls back to a normal START
HANDOVER_POLL_S = 30.0        # RENEWAL-SECOND-ENDS-CHAT: a poll (every ~20 s) must come before the hand-over's own end
RENEW_SLEEP_S = 1.0           # the loop looks again soon while a hand-over runs (not IDLE_SLEEP_S)
RENEW_FIELDS = ("node_id", "model_sha", "draft_sha", "ctx", "slots")   # as serve_launch.RENEW_FIELDS
# SERVE-DISK-1 P1: the staging copy is a transfer buffer; once the launcher has placed (or reused) the model it is dead weight
STAGED_NAME = re.compile(r"^[0-9a-f]{64}\.gguf$")
STAGE_IDLE_PRUNE_S = 3600     # P1: with no plan and no unit, a staged file untouched this long (and not wanted) is removed
STAGE_REASON_DISK = "model_not_staged_disk"   # the closed staging reason when G1 refuses (class only, no numbers)
LAUNCH_RESULT = RUNNING.parent / "result.json"   # the launcher's last run: {"result", "at", "plan_id"} (REFUSE-REPORT)
# REFUSE-REPORT: the launcher's refusal word -> the reason the backend gets (closed list, class only)
REFUSAL_REASONS: Dict[str, str] = {
    "limits_reconcile_failed": "limits_failed", "model_disk_floor": "disk_floor",
    "model_not_staged": "model_missing", "model_sha_mismatch": "model_sha",
    "model_staging_not_regular_or_not_owned": "model_file", "split_serve_active": "split_active",
    "plan_replayed": "plan_replayed",   # REPLAY-READS-AS-REFUSED (auditor-3 00:43:30Z): the new process's old plan, refused
}
# REFUSE-REPORT: these are never reported as a refusal of the plan (the duty keeps saying unit_not_answering)
NOT_REFUSALS = ("start_rate_limited", "node_paused", "plan_expires_too_soon")


def refusal_of(res: Any, plan_id: str) -> Optional[Tuple[str, Any]]:
    """(reason, the launcher's "at") when the launcher's last run refused THIS plan; None otherwise. Anything that
    ends a start and is not listed above is "other"."""
    if not isinstance(res, dict) or res.get("plan_id") != plan_id:
        return None
    code = res.get("result")
    if not isinstance(code, str) or not code or code.startswith(("started:", "stopped:")):
        return None
    word = code[len("refused:"):] if code.startswith("refused:") else code
    at = res.get("at")
    if word in NOT_REFUSALS or word.startswith("renewal_") or not isinstance(at, int):
        return None
    return "refused:" + REFUSAL_REASONS.get(word, "other"), at


def _launch_result() -> Any:
    try:
        return json.loads(LAUNCH_RESULT.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


STAGE_REFUSED: Dict[str, str] = {}            # sha -> "disk" when the last stage attempt was refused by G1
STAGE_PRUNE_EVERY_S = 30      # the staging prune is looked at this often (called from tick(), the duty's own loop thread; never from on_get_job, the daemon's poll path)


class _NoNonces:
    """The daemon's PRE-check must not consume a nonce: the root launcher keeps the real store."""

    def seen(self, nonce: str, now: float) -> bool:
        return False

    def remember(self, nonce: str, expires_at: int, now: float) -> None:
        return None


WIN_MAC_GATE_ENV = "MESHEMBED_SERVE_WIN_MAC"    # WIN-MAC-SERVE PR 1: the per-OS gate, OFF by default (flag off = the old answer)


def daemon_is_admin(platform: str) -> bool:
    """W6 (WIN-MAC-SERVE rev 3) with the ruling of 12-27 (Q2): True when the administrator rights are SWITCHED ON in this process, or
    cannot be verified (fail closed). Windows: admin_token reads the process's own token (Administrators enabled, or a High integrity
    level); a person who is an administrator but runs with a filtered token (the usual single-account computer under UAC) is NOT
    refused. Membership in the group alone is not the test (auditor-3 02:22:54Z, 1). macOS: uid 0, or the 'admin' group among this
    process's groups. Any error counts as admin."""
    if platform.startswith("win"):
        from . import admin_token as AT
        code = AT.check(platform)                  # OK, or one of the three that count as admin; COULD_NOT_CHECK is fail closed
        return code != AT.OK
    if platform == "darwin":
        try:
            import grp
            return os.getuid() == 0 or grp.getgrnam("admin").gr_gid in os.getgroups()
        except Exception:
            return True
    return True


def why_off(env: Dict[str, str], platform: str = sys.platform, unit: Path = LAUNCH_PATH_UNIT) -> Optional[str]:
    """None when the duty may start, else the reason it stays off (reported as hw.serve.reason)."""
    if not platform.startswith("linux"):
        if env.get(WIN_MAC_GATE_ENV, "0") != "1":
            return "serve_linux_only"
        # PR 1 never starts a model on Windows or macOS: the launcher (W1, W4, W8) is not built yet, so the answer is
        # always a named reason. The W6 check is the first guard the launcher will need.
        if daemon_is_admin(platform):
            return "daemon_admin_or_unverified"
        return "serve_launcher_not_built"
    if not linux_unit_ok(unit):
        return "serve_not_installed"
    if env.get("MESHEMBED_SERVE", "0") != "1":
        return "serve_off"
    return None





def _spawn(fn: Callable[[], None]) -> None:
    threading.Thread(target=fn, name="serve-stage", daemon=True).start()



class ServeDuty:
    """One per daemon. Thread-safe: intake runs on the poll thread, the loop on its own thread."""

    def __init__(self, node_id: str, post: Callable[[str, Dict[str, Any], float], Tuple[int, Any]], *,
                 gate: Callable[[], Optional[str]], paused: Callable[[], bool],
                 stage: Callable[[str], bool], model_id_for: Callable[[str], Optional[str]],
                 request: Path = REQUEST, sock: Path = SC.SOCKET, clock: Callable[[], float] = time.time,
                 health: Optional[Callable[[], bool]] = None, trusted: Optional[Dict[str, str]] = None,
                 serve_once: Callable[..., str] = SC.serve_once,
                 running_plan: Optional[Callable[[], Optional[str]]] = None,
                 spawn: Callable[[Callable[[], None]], None] = _spawn,
                 split_plan: Optional[Callable[[], Optional[Dict[str, Any]]]] = None,
                 split_running: Optional[Callable[[], Optional[str]]] = None,
                 stage_running: Optional[Callable[[str], bool]] = None, staging: Optional[Path] = None,
                 platform: Optional[Any] = None):
        self.node_id, self.post = node_id, post
        self.platform = platform if platform is not None else LinuxServePlatform(sock=sock, request=request)   # S-1
        self.staging_dir = staging        # P1 prunes ONLY a directory the caller names (a test never touches the real home)
        self._plan_shas: Dict[str, Tuple[str, Optional[str]]] = {}   # plan_id -> (model_sha, draft_sha) of the last intake
        self.running_plan = running_plan if running_plan is not None else self.platform.running
        self.spawn = spawn
        # the daemon-side head (SPLIT-SERVE, auditor 2026-11-02 21:13:50Z): a serve split plan handed to the SPLIT
        # launcher (split_handoff verified it); what runs comes ONLY from that launcher's root-written records
        from . import split_handoff as _SH
        self.split_plan = split_plan or (lambda: _SH.serve_split_role(node_id))
        self.split_running = split_running or _SH.split_coord_running
        self.stage_running = stage_running or _SH.stage_running
        self._split_serving: Dict[str, Any] = {"running": False}   # serve_once never writes a serve-launch STOP for it
        self.gate, self.paused, self.stage, self.model_id_for = gate, paused, stage, model_id_for
        self.request, self.sock, self.clock = request, sock, clock
        self.health = health or self.platform.health
        self.trusted, self.serve_once = trusted, serve_once
        self._lock = threading.Lock()
        self._active: Optional[Dict[str, Any]] = None      # {"plan": body, "envelope": env, "model_id": str}
        self._started_at = 0.0
        self._stopped_plan: Optional[str] = None            # a plan stopped once is never started again
        self._serving: Dict[str, Any] = {"running": False}
        self._ready_plans: set = set()       # OWNER-MEM: plans that have answered once (their health stalls are not a load)
        self._reason = "no_plan"
        self._staging: Dict[str, str] = {}                 # F-2: sha -> "busy" | "done" | "failed"
        self._placed_done: set = set()                     # FIX B: shas whose "done" came from a verified PLACED copy (no staging file)
        self._staging_plan: Optional[str] = None            # the plan whose model is being staged
        self._leftover_at: Optional[float] = None           # Q-1: when a STOP for a leftover unit was last written
        self._renew_at: Optional[float] = None              # RENEW-1: when a RENEW request was written (None = none)
        self._renew_from: Optional[str] = None              # RENEWAL-SECOND-ENDS-CHAT: the plan a renewal comes FROM
        self._handover_until: Optional[float] = None        # RENEWAL-SECOND-ENDS-CHAT: until when that plan is not foreign
        self._prune_at = 0.0                                # P1: when the staging prune last looked

    # --- staging off the poll path (F-2) ---------------------------------------------------------------------------
    def _stage_state(self, shas: List[str]) -> str:
        """Under self._lock. "done" when every sha is staged; "busy" while a background copy/download runs (one per
        sha); "failed" once, after which the next intake retries."""
        for sha in shas:
            st = self._staging.get(sha)
            if st == "done":
                # FIX B (auditor 21:38:43Z): a sha whose "done" came from a verified PLACED copy has no staging file, and only a
                # staging-file prune used to clear "done". So for those shas only, re-check at every intake: a staging file or a
                # placed copy that still verifies keeps "done"; otherwise drop "done" and stage. Every other sha is unchanged.
                if sha not in self._placed_done:
                    continue
                from . import llm as _llm
                base = self.staging_dir if self.staging_dir is not None else STAGING
                if (base / f"{sha}.gguf").exists() or _llm.placed_record_ok(sha):
                    continue
                del self._staging[sha]
                self._placed_done.discard(sha)
                st = None
            if st == "busy":
                return "busy"
            if st == "failed":
                del self._staging[sha]
                return "failed"
            self._staging[sha] = "busy"

            def work(sha: str = sha) -> None:
                try:
                    ok = bool(self.stage(sha))
                except Exception:
                    ok = False
                placed = False
                if ok:
                    from . import llm as _llm
                    base = self.staging_dir if self.staging_dir is not None else STAGING
                    # FIX B: "done" with no staging file and a verified placed copy = a placed skip (tracked for the intake re-check)
                    placed = not (base / f"{sha}.gguf").exists() and _llm.placed_record_ok(sha)
                with self._lock:
                    self._staging[sha] = "done" if ok else "failed"
                    if placed:
                        self._placed_done.add(sha)
                    else:
                        self._placed_done.discard(sha)
            self.spawn(work)
            return "busy"
        return "done"

    # --- P1: the staging prune (SERVE-DISK-1; user side, no privilege) -------------------------------------------------
    def _request_shas(self) -> Optional[set]:
        """The shas named by the serve-request file now on disk (this daemon's own outstanding START or RENEW). A STOP or
        an empty file names none. None = a request we cannot read: the prune stands down (fail closed)."""
        try:
            raw = self.request.read_text(encoding="utf-8")
        except FileNotFoundError:
            return set()
        except OSError:
            return None
        if not raw.strip():
            return set()
        try:
            d = json.loads(raw)
            if isinstance(d, dict) and d.get("action") == "stop":
                return set()
            body = d["plan"]["plan"]
            return {x for x in (body.get("model_sha"), body.get("draft_sha")) if isinstance(x, str)}
        except Exception:
            return None

    def _unlink_staged(self, shas: List[str], min_age_s: float = 0.0) -> List[str]:
        """Unlink staging/<sha>.gguf for each sha: the name must match ^[0-9a-f]{64}\\.gguf$, lstat a regular file
        owned by us, unlinked by NAME inside an O_DIRECTORY|O_NOFOLLOW dir fd (a symlink or a foreign file is never
        touched). No hashing: deleting our own buffer cannot install anything. Forgets the "done" mark so a later plan
        stages it again from the cache."""
        try:
            dfd = os.open(str(self.staging_dir), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        except OSError:
            return []
        gone: List[str] = []
        try:
            now = self.clock()
            for sha in shas:
                name = f"{sha}.gguf"
                if not STAGED_NAME.match(name):
                    continue
                try:
                    st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or now - st.st_mtime < min_age_s:
                    continue
                try:
                    os.unlink(name, dir_fd=dfd)
                except OSError:
                    continue
                gone.append(sha)
        finally:
            os.close(dfd)
        if gone:
            with self._lock:
                for sha in gone:
                    if self._staging.get(sha) == "done":
                        del self._staging[sha]
            log.warning("serve_duty.staging_pruned n=%d", len(gone))
        return gone

    def _prune_staging(self) -> List[str]:
        """P1. (A) the launcher's running.json names OUR active plan: its model/draft staging copies are dead weight.
        (B) no active plan and no running unit: any staged file older than an hour. Never a sha named by D-4's set: this
        daemon's outstanding request file, a copy being staged, or any OTHER verified plan of the last poll (a queued
        renewal or second plan for the same sha). Never raises."""
        try:
            if self.staging_dir is None:
                return []
            now = self.clock()
            if now - self._prune_at < STAGE_PRUNE_EVERY_S:
                return []
            self._prune_at = now
            with self._lock:
                act, plan_shas, renewing = self._active, dict(self._plan_shas), self._renew_at is not None
                busy = {x for x, st in self._staging.items() if st == "busy"}
            running = self.running_plan()
            req = self._request_shas()
            if req is None:
                return []
            active_id = act["plan"]["plan_id"] if act is not None else None
            protect = set(req) | busy
            for pid, shas in plan_shas.items():
                if pid != active_id:
                    protect |= {x for x in shas if x}
            if act is not None:
                if running != active_id or renewing:
                    return []
                cands = [x for x in (act["plan"]["model_sha"], act["plan"]["draft_sha"]) if x]
                min_age = 0.0
            elif running is None:
                try:
                    names = os.listdir(str(self.staging_dir))
                except OSError:
                    return []
                cands = [n[:-5] for n in names if STAGED_NAME.match(n)]
                min_age = float(STAGE_IDLE_PRUNE_S)
            else:
                return []
            return self._unlink_staged([x for x in cands if x not in protect], min_age)
        except Exception as exc:                            # noqa: BLE001
            log.warning("serve_duty.staging_prune_error %s", type(exc).__name__)
            return []

    # --- stopping (P3-4) -------------------------------------------------------------------------------------------
    def _stop(self, reason: str) -> None:
        self._renew_at, self._renew_from, self._handover_until = None, None, None   # a stop ends any hand-over
        self.platform.stop(reason)
        self._serving["running"] = False
        if self._active is not None:
            self._stopped_plan = self._active["plan"]["plan_id"]
        self._active = None
        self._reason = reason
        log.warning("serve_duty.stop reason=%s", reason)

    def _blocked(self) -> Optional[str]:
        try:
            if self.paused():
                return "paused"
        except Exception:
            return "paused"                                 # cannot tell = paused (fail closed)
        try:
            return self.gate()
        except Exception:
            return "gate_unknown"

    # --- intake (every successful get_job response) ----------------------------------------------------------------
    def on_get_job(self, resp: Dict[str, Any]) -> None:
        now = self.clock()
        envs = resp.get("serve_plans") if isinstance(resp, dict) else None
        # PN-3 (SV-PIN-1's node half, auditor 2026-11-02 17:34:57Z): serve ONLY a model ticked on this node, as the
        # backend's poll says (pinned_models: empty/null = serve nothing). A poll WITHOUT the key is unknown: nothing new
        # starts and nothing is stopped for it.
        known = isinstance(resp, dict) and "pinned_models" in resp
        pins = resp.get("pinned_models") if known else None
        ticked = {m for m in pins if isinstance(m, str)} if isinstance(pins, list) else set()
        verified: List[Tuple[Dict[str, Any], Any]] = []
        for env in envs if isinstance(envs, list) else []:
            try:
                body = SP.verify_serve_plan(env, self.node_id, now=now, nonces=_NoNonces(), trusted=self.trusted)
            except Exception:
                continue                                    # a forged, foreign, expired or malformed plan: ignored
            if known and self.model_id_for(body["model_sha"]) not in ticked:
                continue                                    # PN-3: not ticked here: never started (nor kept)
            verified.append((body, env))
        if known and self._active is not None and self._active["model_id"] not in ticked:
            with self._lock:
                self._stop("model_not_ticked")              # PN-3: the owner unticked it: stop at once
            return
        with self._lock:
            ids = {b["plan_id"] for b, _ in verified}
            self._plan_shas = {b["plan_id"]: (b["model_sha"], b["draft_sha"]) for b, _ in verified}
            if self._staging_plan not in ids:
                self._staging_plan = None                   # its plan is gone: the staged file stays, the plan does not
            if self._active is not None:
                act = self._active["plan"]
                if act["plan_id"] not in ids:
                    # RENEW-1 (auditor 18:53:23Z): a VERIFIED plan with every signed field equal is a RENEWAL of the
                    # running unit, not a revocation: the root launcher keeps the unit (no restart). A plan that does
                    # not verify never counts (it was dropped above), so a failed renewal still stops (plan_revoked).
                    ren = next((be for be in sorted(verified, key=lambda be: -be[0]["expires_at"])
                                if all(be[0].get(k) == act.get(k) for k in RENEW_FIELDS)
                                and be[0]["expires_at"] - now >= MIN_REMAINING_S), None)
                    if ren is None:
                        self._stop("plan_revoked")          # (b): absent = revoked, also when the key is missing
                        return
                    body, env = ren
                    asked = self.platform.renew(env)
                    self._active = {"plan": body, "envelope": env, "model_id": self._active["model_id"]}
                    self._renew_at, self._renew_from = now, act["plan_id"]
                    self._handover_until = now + RENEW_WAIT_S + HANDOVER_POLL_S
                    if asked:
                        log.warning("serve_duty.renew plan=%s from=%s", body["plan_id"], act["plan_id"])
                    else:
                        # the system cannot renew in place: a normal START of the renewed plan, now (not after RENEW_WAIT_S)
                        self.platform.start(env)
                        self._renew_at, self._renew_from, self._started_at = None, act["plan_id"], now
                        self._handover_until = now + RENEW_WAIT_S
                        log.warning("serve_duty.renew_not_asked_start plan=%s", body["plan_id"])
                elif act["expires_at"] - now < MIN_REMAINING_S:
                    self._stop("plan_expired")
                elif self._renew_at is not None:
                    if self.running_plan() == act["plan_id"]:
                        self._renew_at, self._renew_from, self._handover_until = None, None, None  # the launcher took it
                    elif now - self._renew_at >= RENEW_WAIT_S:
                        # the launcher refused (fields, unit or record differ): a normal START of the same plan; its own
                        # limit begins anew (RENEWAL-SECOND-ENDS-CHAT: the launcher's record may still be the old plan)
                        self.platform.start(self._active["envelope"])
                        self._renew_at, self._started_at = None, now      # once: never a second fallback START
                        self._handover_until = now + RENEW_WAIT_S
                        log.warning("serve_duty.renew_fallback_start plan=%s", act["plan_id"])
                return
            blocked = self._blocked()
            if blocked:
                self._reason = blocked
                return
            if now - self._started_at < START_BACKOFF_S:
                return
            if not known:
                return                                      # PN-3: ticks unknown on this poll: nothing new starts
            for body, env in sorted(verified, key=lambda be: -be[0]["expires_at"]):
                if body["plan_id"] == self._stopped_plan or body["expires_at"] - now < MIN_REMAINING_S:
                    continue
                mid = self.model_id_for(body["model_sha"])
                if not mid:
                    self._reason = "model_not_in_catalogue"
                    continue
                st = self._stage_state([body["model_sha"]] + ([body["draft_sha"]] if body["draft_sha"] else []))
                if st == "busy":                            # F-2: never blocks the poll loop; the next intake checks
                    self._reason, self._staging_plan = "staging", body["plan_id"]
                    return
                if st == "failed":
                    shas = [body["model_sha"]] + ([body["draft_sha"]] if body["draft_sha"] else [])
                    self._reason = STAGE_REASON_DISK if any(STAGE_REFUSED.get(x) == "disk" for x in shas) \
                        else "model_not_staged"
                    self._staging_plan = None
                    continue
                self._staging_plan = None
                self.platform.start(env)
                self._active = {"plan": body, "envelope": env, "model_id": mid}
                self._started_at = now
                self._serving["running"] = True
                self._reason = "starting"
                log.warning("serve_duty.start plan=%s", body["plan_id"])
                return
            if not verified:
                self._reason = "no_plan"

    # --- readiness (hardware_info.serve) ---------------------------------------------------------------------------
    def status(self) -> Dict[str, Any]:
        with self._lock:
            act = self._active
            reason = self._reason
            staging_plan = self._staging_plan
        running = self.running_plan()                       # F-3c: reported so the backend need not take our word
        if act is None:
            # RD-1 (auditor 2026-10-28 15:57Z): idle, the gate reason comes first, so "no_plan" means exactly
            # "capable, idle, not gated" -- the backend gives a FIRST plan only to that state (serve_warmset.serve_capable)
            blocked = self._blocked()
            if running is None:
                sp = self._split()
                if sp is not None:
                    return self._split_status(sp, blocked)
            if not blocked and running is not None:
                reason = "stopping_leftover"                # Q-1: no plan of ours, yet a unit runs: being stopped
            out: Dict[str, Any] = {"ready": False, "reason": blocked or reason, "running_plan_id": running}
            if not blocked and reason == "staging" and staging_plan:
                out["plan_id"] = staging_plan               # F-2: staging the model of this plan
            return out
        pid = act["plan"]["plan_id"]
        out = {"ready": False, "plan_id": pid, "model_sha": act["plan"]["model_sha"], "running_plan_id": running}
        if act["plan"]["expires_at"] - self.clock() < MIN_REMAINING_S:
            out["reason"] = "plan_expired"
        elif self._blocked():
            out["reason"] = self._blocked()
        elif self._renewing_from(running):
            out["reason"], out["running_plan_id"] = "unit_not_answering", None   # RENEWAL-SECOND-ENDS-CHAT: loading
        elif running is not None and running != pid:
            out["reason"] = "unit_plan_mismatch"            # F-3b (R3): the launcher runs ANOTHER plan
        elif running is None or not self.health():
            # REFUSE-REPORT: a launcher refusal of THIS plan, at the first refusal, in place of "not answering"
            refused = self._refused_reason(pid) if running is None else None
            out["reason"] = refused or "unit_not_answering"  # not started yet, or loading
        else:
            out["ready"], out["reason"] = True, "ok"        # ready = our plan, started by the launcher, answering
        return out

    # --- REFUSE-REPORT: the launcher's refusal of our plan, reported at the FIRST refusal (no second start: the plan's
    # nonce is taken at the launcher's verification, so a repeat start of the same plan is refused as replayed)
    def _opener(self) -> Dict[str, Any]:
        """The platform's hooks for serve_once, the same for every system: the connection to the server, and the stop of a
        yield. (The test fakes of serve_once take **kw.)"""
        return {"opener": self.platform.connect, "stopper": self.platform.stop}

    def _refused_reason(self, pid: str) -> Optional[str]:
        got = refusal_of(self.platform.last_result(), pid)
        return got[0] if got else None

    # --- a serve split plan (the daemon-side head) ---------------------------------------------------------------------
    def _split(self) -> Optional[Dict[str, Any]]:
        try:
            sp = self.split_plan()
        except Exception:
            return None                                     # cannot tell = no split plan (never routable)
        return sp if isinstance(sp, dict) and sp.get("role") in ("coordinator", "stage") else None

    def _split_status(self, sp: Dict[str, Any], blocked: Optional[str]) -> Dict[str, Any]:
        pid = sp["plan_id"]
        if sp["role"] == "stage":                           # never routed; not serve_capable for a whole plan meanwhile
            up = False if blocked else bool(self.stage_running(pid))
            return {"ready": up, "plan_id": pid, "role": "stage", "running_plan_id": None,
                    "reason": blocked or ("ok" if up else "stage_not_running")}
        running = self.split_running()                      # F-3c: the SPLIT launcher's record, never our belief
        out: Dict[str, Any] = {"ready": False, "plan_id": pid, "model_sha": sp["model_sha"], "running_plan_id": running}
        if sp["expires_at"] - self.clock() < MIN_REMAINING_S:
            out["reason"] = "plan_expired"
        elif blocked:
            out["reason"] = blocked                         # head 5 releases the plan; nothing is stopped from here
        elif running is not None and running != pid:
            out["reason"] = "unit_plan_mismatch"
        elif running is None or not self.health():
            out["reason"] = "unit_not_answering"            # the probe, then serve-coord, still loading
        else:
            out["ready"], out["reason"] = True, "ok"
        return out

    def _split_tick(self) -> str:
        sp = self._split()
        if sp is None:
            return "no_plan"
        if sp["role"] != "coordinator":
            return "idle"
        if self._blocked() or sp["expires_at"] - self.clock() < MIN_REMAINING_S:
            return "idle"
        if self.split_running() != sp["plan_id"] or not self.health():
            return "unit_not_answering"
        mid = self.model_id_for(sp["model_sha"])
        if not mid:
            return "idle"

        def decide() -> Tuple[bool, str]:
            r = self._blocked()
            return r is None, r or "ok"
        # NEVER a serve-launch request for a split plan: its own serving dict starts not-running, so a yield writes no
        # STOP (the split launcher owns the units; a gate releases the plan through head 5)
        self._split_serving["running"] = False
        return self.serve_once(self.post, self.node_id, [mid], decide=decide, sock=self.sock, stop_path=self.request, **self._opener(),
                               serving=self._split_serving)

    # --- the poll loop (one thread) --------------------------------------------------------------------------------
    def tick(self) -> str:
        self._prune_staging()                                # P1 (the duty loop thread, throttled, never raises)
        with self._lock:
            act = self._active
            if act is not None and act["plan"]["expires_at"] - self.clock() < MIN_REMAINING_S:
                self._stop("plan_expired")
                return "stopped:plan_expired"
            if act is not None:
                blocked = self._blocked()
                if blocked:
                    self._stop(blocked)                     # P3-4: STOP, then no poll
                    return f"stopped:{blocked}"
        if act is None:
            # Q-1 (auditor 2026-10-28 16:38Z): the launcher consumes a request when it reads it, so a STOP lost after
            # that (the launcher died mid-run, a future bug) would leave a revoked plan's unit running unnoticed.
            # Converge: while the launcher still records a running plan and we hold none, re-write a STOP each period.
            if self.running_plan() is not None:
                now = self.clock()
                if self._leftover_at is None or now - self._leftover_at >= LEFTOVER_STOP_S:
                    self.platform.stop("stopping_leftover")
                    self._leftover_at = now
                    log.warning("serve_duty.stop reason=stopping_leftover")
                return "stopping_leftover"
            self._leftover_at = None
            return self._split_tick()
        running = self.running_plan()
        if running is not None and running == act["plan"]["plan_id"] and self._handover_until is not None:
            with self._lock:                                # the launcher records the new plan: the hand-over is over
                if self._active is act:
                    self._renew_at, self._renew_from, self._handover_until = None, None, None
        if self._renewing_from(running):
            return "renewing"                               # RENEWAL-SECOND-ENDS-CHAT: the launcher still on the plan we renew from
        if running is not None and running != act["plan"]["plan_id"]:
            with self._lock:
                # one more look inside the lock: the launcher may have switched since the read above (auditor-3 07:15:21Z)
                again = self.running_plan()
                if self._active is act and again is not None and again != act["plan"]["plan_id"] \
                        and not self._renewing_from(again):
                    self._stop("unit_plan_mismatch")        # F-3b: never serve a plan that is not ours
                    return "stopped:unit_plan_mismatch"
                # the launcher switched between the two reads (auditor-3 07:16:39Z, auditor MAIN 07:16:46Z): no stop; a hand-over
                # answer, so the loop looks again soon
                return "renewing"
        if running is None or not self.health():
            return "unit_not_answering"
        def decide() -> Tuple[bool, str]:
            r = self._blocked()
            return r is None, r or "ok"

        out = self.serve_once(self.post, self.node_id, [act["model_id"]], decide=decide, sock=self.sock,
                              stop_path=self.request, serving=self._serving, **self._opener())
        if out.startswith("yield:"):
            with self._lock:
                if self._active is not None:
                    self._stopped_plan = self._active["plan"]["plan_id"]
                self._active = None
                self._reason = out.split(":", 1)[1]
        return out

    def _renewing_from(self, running: Optional[str]) -> bool:
        """RENEWAL-SECOND-ENDS-CHAT (auditor-3 07:11:08Z): a renewal in place is answered by the root launcher about 1.3 s
        later. While it still records exactly the plan the renewal comes FROM, and the renewal's own limit (RENEW_WAIT_S) is
        not over, the hand-over is not a foreign plan. After the limit: as today."""
        return (self._renew_from is not None and self._handover_until is not None and running == self._renew_from
                and self.clock() < self._handover_until)

    def loading_plan(self) -> Optional[str]:
        """OWNER-MEM (auditor-3 20:41:51Z, 23:02:37Z; developer 2026-12-26/27): the id of the plan whose load is ours right now,
        or None. A plan is loading: a chat plan taken and not yet answered (only "unit_not_answering", and only until its
        first answer); a split member whose unit runs (not held out); a split plan not yet answering. Read from status()
        and the duty's own sets; no other state."""
        with self._lock:
            act = self._active
        sp = self._split()
        if act is None and sp is None:
            return None
        if sp is not None and sp.get("role") == "stage":
            if self._blocked():
                return None
            pid = sp["plan_id"]
            return pid if self.stage_running(pid) else None
        st = self.status()
        pid = st.get("plan_id")
        if st.get("ready"):
            if pid:
                with self._lock:
                    if len(self._ready_plans) >= 64:
                        self._ready_plans.clear()
                    self._ready_plans.add(pid)
            return None
        if not pid or pid in self._ready_plans:
            return None
        return pid if st.get("reason") == "unit_not_answering" else None

    def loading(self) -> bool:
        """The boolean form of loading_plan()."""
        return self.loading_plan() is not None

    def stop(self) -> None:
        with self._lock:
            if self._active is not None or self._serving.get("running"):
                self._stop("shutdown")

    def run(self, stop_event: threading.Event) -> None:
        while not stop_event.is_set():
            try:
                out = self.tick()
            except Exception as exc:                        # never takes the daemon down
                log.warning("serve_duty.error %s", type(exc).__name__)
                out = "error"
            if out == "renewing":
                stop_event.wait(RENEW_SLEEP_S)                  # a hand-over: look again soon
            elif out in ("no_plan", "unit_not_answering", "error", "idle", "stopping_leftover") or out.startswith("stopped:"):
                stop_event.wait(IDLE_SLEEP_S)
        self.stop()


def stage_from_catalogue(sha: str, *, staging: Path = STAGING) -> bool:
    """Copy the daemon's sha-verified weights for `sha` to staging/<sha>.gguf (a fresh file, one link). The root
    launcher hashes the bytes again before installing them."""
    from . import llm
    dst = staging / f"{sha}.gguf"
    try:
        st = dst.lstat()
        if st.st_nlink == 1 and not dst.is_symlink() and st.st_size > 0:
            return True
    except OSError:
        pass
    # 0.3.91 FIX B: the placed copy is one the daemon already hash-verified (persisted serve record, same size/mtime/inode):
    # nothing to copy, no catalogue fetch, no write. The unit's ExecStartPre G2 still re-hashes it at start.
    if llm.placed_record_ok(sha):
        log.warning("serve_duty.stage_skipped_placed sha=%s", sha[:12])     # one line per skip (the journal's proof of a skip)
        return True
    spec = next((s for s in llm.load_catalog(include_serve_only=True).values() if s.sha256 == sha), None)
    if spec is None:
        return False
    STAGE_REFUSED.pop(sha, None)
    src = llm.ensure_model(spec)
    if src is None:
        return False
    staging.mkdir(mode=0o700, parents=True, exist_ok=True)
    # SERVE-DISK-1 G1: the copy may not leave the staging disk under the headroom floor (the same floor as the warm pass).
    # Size = the cached file's own size. Free space unreadable = no refusal (as warm_models); the root G2 still guards P.
    free = llm._free_disk_gb(staging)
    try:
        need_gb = src.stat().st_size / (1024.0 ** 3)
    except OSError:
        need_gb = spec.size_mb / 1024.0
    if free is not None and free - need_gb < llm.DISK_HEADROOM_GB:
        STAGE_REFUSED[sha] = "disk"
        log.warning("serve_duty.stage_refused reason=disk")
        return False
    tmp = staging / f".{sha}.part"
    try:
        tmp.unlink(missing_ok=True)
        SPACE.copy_paced(str(src), str(tmp), SPACE.mbps())     # SP-CAP: paced (PROD-STALL-2)
        os.chmod(tmp, 0o600)
        os.replace(tmp, dst)
        return True
    except OSError:
        tmp.unlink(missing_ok=True)
        return False


def model_id_from_catalogue(sha: str) -> Optional[str]:
    from . import llm
    return next((s.model_id for s in llm.load_catalog(include_serve_only=True).values() if s.sha256 == sha), None)
