"""M2 build #4, node half: measure RTT to the members of a VERIFIED probe plan.

docs/DESIGN_DI_CHAIN_FORMATION.md section 4; auditor decisions D1-D3 (2026-10-12); this build
needs its per-build GO. Off unless MESHEMBED_ENABLE_SPLIT=1 on the node.

- The plan comes from POST /node_probe_plan and is acted on ONLY after
  split_plan_verify.verify_plan (closed schema, compiled-in key, names this node, unexpired,
  unseen nonce). Until a release compiles the split-plan key in, every plan is refused and
  nothing is measured.
- Targets are the OTHER members' overlay /32s from that verified plan, and nothing else
  (each re-checked to be a host in 10.44.0.0/16): no arbitrary host, no scan.
- RTT is measured IN-PROCESS, no exec: an unprivileged ICMP echo over a datagram socket
  (needs net.ipv4.ping_group_range to cover the service gid); if the kernel refuses that
  socket, a TCP connect to a fixed port of the peer (SYN -> SYN/ACK or RST = one round trip).
  At most PINGS packets per peer, each bounded by TIMEOUT_S. Neither method -> no number
  for that peer (it simply stays unmeasured: fail closed, it is never grouped into a site).
- No listener is opened (D3: no bandwidth). The report is numbers only:
  {"node_id", "plan_id", "results": [{"peer_node_id", "rtt_ms"}]}.
"""
from __future__ import annotations

import ipaddress
import logging
import os
import socket
import statistics
import struct
import threading
import time
from typing import Any, Callable, Dict, List, Optional

from . import split_plan_verify as V

log = logging.getLogger(__name__)

PINGS = 5
TIMEOUT_S = 2.0
TCP_PORT = 9                 # "discard": closed on nodes, so a live peer answers with RST
INTERVAL_S = 300.0           # ask for a plan at most every 5 min
# P4 node half, option B (auditor-3 18:01Z B1-B4): every member of a round signs ONE body, so issued_at is shared;
# the window starts at the anchor + PROBE_START_LEAD_S on every node (no grid). LEAD >= the poll interval + 30 s (auditor P-1):
# a member fetches anywhere in [anchor, anchor + INTERVAL_S], so the start must come after the last fetch. Pinned by a test.
PROBE_START_LEAD_S = INTERVAL_S + 30
# The signed split-plan body has NO issued_at (backend split_signing.build_body signs expires_at = now + lifetime_s). A probe
# round is signed with the fixed PROBE_LIFETIME_S, so the round's issue time is expires_at - PROBE_LIFETIME_S: the SAME on every node.
# Mirror of backend split_probe PROBE_LIFETIME_S (3600); a test pins this value. A change on the backend is a protocol change.
PROBE_LIFETIME_S = 3600
OVERLAY_LEAD_S = 10.0        # P-2: the overlay is built this long before the window opens
RENEW_EVERY_S = 90.0        # P-2: the lease is renewed at start and at start+90 s (touch_keep stores int seconds; the check is <= 180)


def _pause(seconds: float, sleep: Optional[Callable[[float], None]], stop) -> bool:
    """C1: wait `seconds`. With a stop event the wait is the event's (a drain ends it at once); returns True if stop was set."""
    if isinstance(stop, threading.Event):                    # the daemon's real drain event: a set event ends the wait at once
        return bool(stop.wait(seconds)) or stop.is_set()
    (sleep or time.sleep)(seconds)                          # tests' fake stand-ins keep the no-op-sleep model
    return False


def _clock_check(date_hdr: Optional[str], arrived: Optional[float]) -> str:
    """P-3: the node's clock against the backend's Date (plan-fetch response only). Strict: an absent, unparsable, naive or
    non-UTC Date fails closed; a skew of more than CLOCK_SKEW_S fails closed. The Date is only used to decide to skip."""
    import datetime as _dt
    from email.utils import parsedate_to_datetime
    if not date_hdr or arrived is None:
        return "clock_unknown"
    try:
        d = parsedate_to_datetime(date_hdr)
    except (TypeError, ValueError, IndexError):
        return "clock_unknown"
    if d.tzinfo is None or d.utcoffset() != _dt.timedelta(0):      # naive, or any zone but UTC/GMT
        return "clock_unknown"
    skew = float(arrived) - d.timestamp()
    if abs(skew) > CLOCK_SKEW_S:
        return "clock_skew:%d" % int(round(skew))                # the skew in whole seconds, sign kept
    return "ok"


def _daemon_keep(pid: str, now: float) -> bool:
    from .split_handoff import touch_keep                  # the daemon's own lease writer (split-keep, 0600, atomic)
    return bool(touch_keep(pid, now))
CLOCK_SKEW_S = 5.0          # tolerance on the node's wall clock vs issued_at (B3: a reference check is the next step)
# T89-3 (N15 option (i)): a peer that did not answer the first pass is measured again, inside the lease, while the overlay is up.
RETRY_S = 10.0               # how often the targets with no number yet are measured again
WINDOW_S = 170.0             # ... for at most this long after the overlay came up (split_launch.LEASE_S is 180; a test pins the sum)
MARGIN_S = 10.0              # ... and never closer than this to the lease or to the plan's signed expiry
MEASURE_BOUND_S = PINGS * TIMEOUT_S      # one measure ends within this, so a start needs this much time left


def enabled() -> bool:
    return os.environ.get("MESHEMBED_ENABLE_SPLIT", "0") == "1"


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def _icmp_socket() -> Optional[socket.socket]:
    """An unprivileged ICMP datagram socket, or None when the kernel refuses it."""
    try:
        return socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
    except OSError:
        return None


def _icmp_rtts(sock: socket.socket, ip: str, n: int, timeout: float,
               alive: Optional[Callable[[], bool]] = None) -> List[float]:
    """Echo request/reply over a ping socket (the kernel sets and checks the echo id). `alive` (T89-3, retries only): asked
    before each echo; False stops this target and returns what it has, so a torn-down overlay gets at most the echo in flight."""
    sock.settimeout(timeout)
    out: List[float] = []
    for seq in range(1, n + 1):
        if alive is not None and not alive():
            break
        payload = os.urandom(16)
        hdr = struct.pack("!BBHHH", 8, 0, 0, 0, seq)
        pkt = struct.pack("!BBHHH", 8, 0, _checksum(hdr + payload), 0, seq) + payload
        t0 = time.monotonic()
        try:
            sock.sendto(pkt, (ip, 0))
            while True:
                if time.monotonic() - t0 > timeout:        # T89-3 (P-3): checked first, so a stray reply cannot hold one echo past TIMEOUT_S
                    break
                data, addr = sock.recvfrom(1024)
                if addr[0] != ip or len(data) < 8:
                    continue
                typ, _code, _ck, _id, rseq = struct.unpack("!BBHHH", data[:8])
                if typ == 0 and rseq == seq and data[8:] == payload:
                    out.append((time.monotonic() - t0) * 1000.0)
                    break
        except (socket.timeout, OSError):
            continue
    return out


def _tcp_rtts(ip: str, n: int, timeout: float, port: int = TCP_PORT,
              alive: Optional[Callable[[], bool]] = None) -> List[float]:
    """connect() time: SYN/ACK (open) or RST (closed) both mean one round trip.
    A timeout or an unreachable error is no measurement. `alive`: as in _icmp_rtts."""
    out: List[float] = []
    for _ in range(n):
        if alive is not None and not alive():
            break
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        t0 = time.monotonic()
        try:
            s.connect((ip, port))
            out.append((time.monotonic() - t0) * 1000.0)
        except ConnectionRefusedError:
            out.append((time.monotonic() - t0) * 1000.0)
        except OSError:
            pass
        finally:
            s.close()
    return out


# N-G20 (auditor-3 00:15:17Z): a good round says in the node's own log how many peers answered and by which method (icmp or
# tcp), and never an address. The method of the last measured number is kept here; no column, no migration.
_LAST_METHOD = "none"


def note_good_round(peers: int, method: str) -> None:
    log.info("probe round ok peers=%d method=%s", peers, method)


def measure(ip: str, *, pings: int = PINGS, timeout: float = TIMEOUT_S,
            icmp_socket: Callable[[], Optional[socket.socket]] = _icmp_socket,
            alive: Optional[Callable[[], bool]] = None) -> Optional[float]:
    """Median RTT in ms to `ip`, or None. ICMP first; TCP only when ICMP is unavailable. `alive` (None = today's behaviour)
    is asked before every packet; the first pass never passes it, the retries do."""
    sock = icmp_socket()
    if sock is not None:
        try:
            rtts = _icmp_rtts(sock, ip, pings, timeout, alive)
        finally:
            sock.close()
        method = "icmp"
    else:
        rtts = _tcp_rtts(ip, pings, timeout, alive=alive)
        method = "tcp"
    if not rtts:
        log.info("probe: no RTT to %s (%s)", ip, method)
        return None
    global _LAST_METHOD
    _LAST_METHOD = method
    return round(max(statistics.median(rtts), 0.001), 3)


def targets(body: Dict[str, Any], my_node_id: str) -> List[Dict[str, str]]:
    """The OTHER members of a verified plan, each re-checked to be an overlay host."""
    out = []
    for m in body["members"]:
        if m["node_id"] == my_node_id:
            continue
        ip = ipaddress.ip_address(m["overlay_ip"])
        if ip.version != 4 or ip not in V.OVERLAY_NET or ip in (V.OVERLAY_NET.network_address,
                                                                  V.OVERLAY_NET.broadcast_address):
            continue
        out.append({"node_id": m["node_id"], "ip": str(ip)})
    return out


def icmp_available() -> bool:
    """True when this host can open the unprivileged ICMP socket (WG-ALWAYS P1: a node advertises split.lan_probe only then)."""
    sock = _icmp_socket()
    if sock is None:
        return False
    sock.close()
    return True


def measure_lan(ip: str, *, pings: int = PINGS, timeout: float = TIMEOUT_S,
                icmp_socket: Callable[[], Optional[socket.socket]] = _icmp_socket) -> Optional[float]:
    """WG-ALWAYS P1 (auditor GO 2026-12-09T07:41:48Z: ICMP only): median RTT in ms to a same-LAN RFC1918 address over the
    unprivileged ICMP socket, or None. NEVER the TCP fallback (that is a connect() to another host's port): no socket = no number."""
    sock = icmp_socket()
    if sock is None:
        log.info("probe: no unprivileged ICMP socket, LAN pair not measured")
        return None
    try:
        rtts = _icmp_rtts(sock, ip, pings, timeout, None)
    finally:
        sock.close()
    if not rtts:
        log.info("probe: no LAN RTT to %s", ip)
        return None
    return round(max(statistics.median(rtts), 0.001), 3)


def lan_targets(body: Dict[str, Any], my_node_id: str, my_lan_addr: Optional[str] = None) -> List[Dict[str, str]]:
    """The OTHER members of a verified lanprobe plan, each re-checked as an RFC1918 non-overlay address (the verifier already
    did) that is not this host's own address."""
    out = []
    for m in body["members"]:
        if m["node_id"] == my_node_id or m["lan_addr"] == my_lan_addr or not V.lan_addr_ok(m["lan_addr"]):
            continue
        out.append({"node_id": m["node_id"], "ip": m["lan_addr"]})
    return out


def run_lan_once(body: Dict[str, Any], post: Callable[[str, dict], dict], my_node_id: str, *,
                 measure_fn: Callable[..., Optional[float]] = measure_lan,
                 my_lan_addr: Optional[str] = None) -> int:
    """A verified lanprobe plan: ping each other member's LAN address ONCE (ICMP only, no overlay, no launcher), report numbers."""
    results = []
    for t in lan_targets(body, my_node_id, my_lan_addr):
        rtt = measure_fn(t["ip"])
        if rtt is not None:
            results.append({"peer_node_id": t["node_id"], "rtt_ms": rtt})
    if not results:
        return 0
    resp = post("/node_probe_report", {"node_id": my_node_id, "plan_id": body["plan_id"], "results": results})
    note_good_round(len(results), "icmp")
    return int((resp or {}).get("stored", 0))


class _NoNonces:
    """PROBE-NONCE (0.3.86): the daemon's look at a probe plan must NOT consume its nonce. The backend re-delivers a probe plan
    while a pair is unmeasured and the daemon polls every 5 min; a nonce consumed at the first look (before the overlay was up
    or any ping sent) made every later delivery plan_replayed, so a launcher that was late (its 5-min timer instead of the path
    trigger) lost the plan for good. The ROOT launcher keeps its own replay store and consumes there; measuring twice only
    re-pings overlay /32s (idempotent), and the signature, node binding, kind and expiry are still verified."""

    def seen(self, nonce: str, now: float) -> bool:
        return False

    def remember(self, nonce: str, expires_at: int, now: float) -> None:
        return None


def _retry(body: Dict[str, Any], pending: List[Dict[str, str]], measure_fn: Callable[..., Optional[float]],
           overlay_alive: Callable[[str], bool], stop, clock: Callable[[], float], deadline: float, *,
           keep_fn: Optional[Callable[[], bool]] = None, renew_at: float = 0.0,
           renew_every: float = 0.0) -> List[Dict[str, Any]]:
    """T89-3: re-measure ONLY the targets with no number yet, every RETRY_S, while the overlay of THIS plan is up and the window is
    open. Every measure start is decided from the clock read AFTER the previous measure returned (nothing assumes how long one took).
    No lease write, no new target, no new packet kind: the same measure_fn on a subset of the verified plan's /32s."""
    pid = body["plan_id"]
    found: List[Dict[str, Any]] = []
    while pending:
        if stop.wait(RETRY_S):
            log.info("probe: stop requested, retries ended for plan %s", pid)
            break
        ended = False
        if keep_fn is not None and clock() >= renew_at:            # P-2: the in-window renewal, at start+90 s and every 90 s
            if not keep_fn():
                log.warning("probe: lease renewal failed inside the window, retries ended for plan %s", pid)
                break
            renew_at += renew_every
        for t in list(pending):
            if stop.is_set() or clock() + MEASURE_BOUND_S > deadline:
                ended = True
                break
            if not overlay_alive(pid):
                log.warning("probe: overlay gone for plan %s, retries ended", pid)
                ended = True
                break
            rtt = measure_fn(t["ip"], alive=lambda: overlay_alive(pid))
            if rtt is not None:
                found.append({"peer_node_id": t["node_id"], "rtt_ms": rtt})
                pending.remove(t)
        if ended or clock() + MEASURE_BOUND_S > deadline:
            break
    return found


def run_once(post: Callable[[str, dict], dict], my_node_id: str, *,
             nonces: Optional[V.NonceStore] = None, trusted: Optional[Dict[str, str]] = None,
             measure_fn: Callable[..., Optional[float]] = measure,
             overlay_up: Optional[Callable[[dict], bool]] = None,
             overlay_alive: Optional[Callable[[str], bool]] = None, stop=None,
             clock: Callable[[], float] = time.monotonic, wall: Callable[[], float] = time.time,
             lan_measure_fn: Callable[..., Optional[float]] = measure_lan,
             lan_addr_fn: Optional[Callable[[], Optional[str]]] = None,
             sleep: Optional[Callable[[float], None]] = None,
             keep: Optional[Callable[[str, float], bool]] = None,
             post_dated: Optional[Callable[[str, dict], Any]] = None) -> Optional[int]:
    """Fetch -> verify -> measure -> report. Returns pairs reported, or None if nothing
    was acted on. `post(path, payload) -> json` is the daemon's authenticated POST.
    T89-3: with `overlay_alive` (the daemon passes split_handoff.probe_overlay_alive) the overlay is checked before the first pass and
    before every retry, the targets that did not answer are measured again inside the lease (see _retry), and the peers found later go
    out in ONE more report. Without it (tests, old callers) there are no retries and nothing else changes."""
    if post_dated is not None:
        fetched, date_hdr, arrived = post_dated("/node_probe_plan", {"node_id": my_node_id})
    else:
        fetched, date_hdr, arrived = post("/node_probe_plan", {"node_id": my_node_id}), None, None
    env = (fetched or {}).get("plan")
    if not env:
        return None
    if post_dated is None:                                     # P-3 fail closed: no dated fetch = no clock check = no measure
        log.warning("probe: clock_unknown (no dated plan fetch) for plan %s; not measured", env.get("plan_id"))
        return None
    verdict = _clock_check(date_hdr, arrived)                  # the Date of THIS response
    if verdict != "ok":                                        # clock_unknown or clock_skew:<whole seconds>: no measure
        log.warning("probe: %s for plan %s; not measured", verdict, env.get("plan_id"))
        return None
    try:
        body = V.verify_plan(env, my_node_id, nonces=_NoNonces() if nonces is None else nonces, trusted=trusted)
    except V.PlanRejected as e:
        log.warning("probe: plan refused (%s)", e)
        return None
    if body["kind"] == "lanprobe":
        try:
            if lan_addr_fn is None:
                from .split_handoff import _primary_lan as lan_addr_fn
            own = lan_addr_fn()
        except Exception:                                    # no route / no module: the address filter simply has no own address
            own = None
        return run_lan_once(body, post, my_node_id, measure_fn=lan_measure_fn, my_lan_addr=own)
    if body["kind"] != "probe":
        log.warning("probe: plan refused (not_a_probe_plan)")
        return None
    # P4 option B: the time checks come BEFORE the overlay is built, so an invalid plan never brings one up
    expires = int(body["expires_at"])
    issued = expires - PROBE_LIFETIME_S                      # the round's issue time, from signed fields only
    now = wall()
    if now < issued - CLOCK_SKEW_S:
        log.warning("probe: refused probe_not_yet_valid (plan %s)", body["plan_id"])
        return None
    if now > expires:
        log.warning("probe: refused probe_expired (plan %s)", body["plan_id"])
        return None
    start = issued + PROBE_START_LEAD_S                     # the SHARED start (the same on every node of the round)
    if start + WINDOW_S > expires:
        log.warning("probe: refused probe_window_outside_lifetime (plan %s)", body["plan_id"])
        return None
    if wall() > start + WINDOW_S - MEASURE_BOUND_S:          # C2: a window with no room for one measure never asks the launcher
        log.warning("probe: refused probe_window_passed (plan %s)", body["plan_id"])
        return None
    pre = (start - OVERLAY_LEAD_S) - wall()                  # P-2: the overlay comes up at start - 10 s, not at fetch time
    if pre > 0 and _pause(pre, sleep, stop):                 # C1: a drain during the wait = return before any overlay request
        log.info("probe: stop during the wait for plan %s; nothing requested", body["plan_id"])
        return None
    if stop is not None and stop.is_set():                   # LOW (auditor-3 05:19:37Z): a drain set = no launcher request, even when no wait ran
        log.info("probe: drain set before the overlay request for plan %s; nothing requested", body["plan_id"])
        return None
    if overlay_up is not None and not overlay_up(env):       # step 3: the ROOT launcher builds meshdi0
        log.warning("probe: the launcher did not bring the overlay up for plan %s", body["plan_id"])
        return None
    if overlay_alive is not None and not overlay_alive(body["plan_id"]):
        log.warning("probe: overlay gone for plan %s, nothing measured", body["plan_id"])
        return 0
    wait = start - wall()                                    # measure ONLY inside [start, start + WINDOW_S]
    if wait > 0 and _pause(wait, sleep, stop):
        return None
    if wall() > start + WINDOW_S:
        log.warning("probe: window missed for plan %s (overlay came up too late)", body["plan_id"])
        return 0
    t_win = clock()                                          # the window's own clock origin: the retries' deadline is fixed from here
    if stop is not None and stop.is_set():                   # auditor 05:16:28Z (2): an unconditional drain check, whether or not a wait ran
        log.info("probe: drain set before the window's first renewal for plan %s; nothing measured", body["plan_id"])
        return None
    renew = keep or _daemon_keep
    # the renewal is stamped on the window's own timeline: start first, then start + the clock's progress since the window opened
    if not renew(body["plan_id"], start) or (overlay_alive is not None and not overlay_alive(body["plan_id"])):
        # P-2 (auditor 05:03:11Z): a failed renewal or a gone overlay at start = do NOT measure this plan (fail closed)
        log.warning("probe: lease renewal or overlay failed at window start (plan %s); not measured", body["plan_id"])
        return 0
    results, pending = [], []
    for t in targets(body, my_node_id):
        rtt = measure_fn(t["ip"])
        if rtt is not None:
            results.append({"peer_node_id": t["node_id"], "rtt_ms": rtt})
        else:
            pending.append(t)
    stored = 0
    if results:
        resp = post("/node_probe_report", {"node_id": my_node_id, "plan_id": body["plan_id"], "results": results})
        stored = int((resp or {}).get("stored", 0))
        note_good_round(len(results), _LAST_METHOD)
    if overlay_alive is None or not pending:
        return stored
    deadline = t_win + max(0.0, WINDOW_S - max(0.0, wall() - start))   # the retries stay inside the shared window (WINDOW_S from its start)
    more = _retry(body, pending, measure_fn, overlay_alive, threading.Event() if stop is None else stop, clock, deadline,
                  keep_fn=lambda: renew(body["plan_id"], start + (clock() - t_win)), renew_at=t_win + RENEW_EVERY_S,
                  renew_every=RENEW_EVERY_S)
    if more:
        try:
            resp = post("/node_probe_report", {"node_id": my_node_id, "plan_id": body["plan_id"], "results": more})
            stored += int((resp or {}).get("stored", 0))
            note_good_round(len(more), _LAST_METHOD)          # N-G20: a round whose peers answer only at the retry says so too
        except Exception as exc:                              # a 409 or any error on report 2: logged, never retried
            log.warning("probe: the second report for plan %s failed (%s)", body["plan_id"], exc)
    return stored


def _overlay_fetch(post: Callable[[str, dict], dict], my_node_id: str) -> dict:
    """PROBE-ROUTE-INTENT (card r5 B): the fetch says it wants only the overlay plan. An older backend's request model forbids the extra
    key and answers 422; then ask once more in the old form, so a backend rollback after a node release leaves the standing tunnel's
    renewal in place. Any other error propagates."""
    try:
        return post("/node_probe_plan", {"node_id": my_node_id, "want": "overlay"}) or {}
    except Exception as exc:
        if getattr(getattr(exc, "response", None), "status_code", None) != 422:
            raise
    return post("/node_probe_plan", {"node_id": my_node_id}) or {}


def overlay_cycle(post: Callable[[str, dict], dict], my_node_id: str, *, hand=None) -> Optional[str]:
    """WG-ALWAYS P2: ask the backend (the same /node_probe_plan route, key overlay_plan) for this node's standing-overlay plan and hand it to
    the root launcher (once per plan id).
    A failure here never disturbs the probe loop."""
    try:
        env = _overlay_fetch(post, my_node_id).get("overlay_plan")
        if not env:
            return None
        if hand is None:
            from .split_handoff import hand_overlay as hand
        return hand(env, my_node_id)
    except Exception as exc:
        log.info("probe: overlay plan cycle skipped (%s)", type(exc).__name__)
        return None


# N-G19 (auditor-3 23:16:22Z): a failed probe round is seen. A warning carries the TYPE of the error, never its text; the same
# type again is logged at most once an hour; a backend without the split part (404) stays at debug, as it is normal there.
_WARNED_AT: Dict[str, float] = {}
WARN_EVERY_S = 3600.0


def _status_of(exc: BaseException) -> Optional[int]:
    """The HTTP status of a failed request: requests.HTTPError carries its Response (as _overlay_fetch reads it)."""
    code = getattr(getattr(exc, "response", None), "status_code", None)
    return code if isinstance(code, int) else None


def _is_backend_without_split(exc: BaseException) -> bool:
    return _status_of(exc) == 404


def report_cycle_failure(exc: BaseException, now: Optional[float] = None) -> None:
    if _is_backend_without_split(exc):
        log.debug("probe cycle: backend without the split part (404)")
        return
    name = type(exc).__name__
    status = _status_of(exc)
    key = f"{name} {status}"                    # a 401 does not hide a 500 for an hour: the status is part of the key
    t = time.monotonic() if now is None else now
    last = _WARNED_AT.get(key)
    if last is not None and t - last < WARN_EVERY_S:
        log.debug("probe cycle failed again (%s), warning suppressed for an hour", key)
        return
    _WARNED_AT[key] = t
    log.warning("probe cycle failed: type=%s status=%s", name, status)


def loop(post: Callable[[str, dict], dict], my_node_id: str, stop, *, clock: Callable[[], float] = time.monotonic,
         post_dated: Callable[[str, dict], Any]) -> None:              # REQUIRED (auditor 05:08:46Z): no default, no unchecked daemon path
    """Daemon thread body (only started when enabled()). `stop` is a threading.Event. The wait is anchored on the cycle START
    (T89-3 P-2): a cycle that spent 260 s asks again after 40 s, so the cadence stays INTERVAL_S however long the retries ran."""
    wait = INTERVAL_S
    while not stop.wait(wait):
        t0 = clock()
        try:
            from .split_handoff import probe_overlay_alive, request_overlay
            run_once(post, my_node_id, overlay_up=request_overlay, overlay_alive=probe_overlay_alive, stop=stop,
                     post_dated=post_dated)
            overlay_cycle(post, my_node_id)
        except Exception as exc:          # 404 = backend without split; anything else: retry later
            report_cycle_failure(exc)
        wait = max(0.0, INTERVAL_S - (clock() - t0))
