"""STAGE-ROLE CONTRACT r9 (design CONTRACT_STAGE_ROLE_2026-12-17_r9.md, sha 07e5ce9c683a). Pure: no file, no socket, no clock
read (now is an input). It reuses the node's verifier by import (canonical, _verify_sig, validate_body, PlanRejected): no
second crypto path. Returns a Decision; the helper (step 3, per OS) acts on it and persists new_mark BEFORE opening the port.
"""
from __future__ import annotations

import ipaddress
import json
from typing import Any, Dict, Iterable, Optional, Tuple

from . import split_plan_verify as V

MAX_ENVELOPE_BYTES = 64 * 1024          # step 1: the size cap on the received bytes
OVERLAY_NET = ipaddress.ip_network("10.44.0.0/24")
MAX_REMAINING_S = 6 * 3600 + 30          # step 12: remaining life at now, 6 h plus the clock margin
FRESH_RECOVERY_S = 6 * 3600 - 120        # R2: a fresh plan after state_unreadable, 21480 s


def _no_duplicate_keys(pairs):
    """Strict parse (auditor-3 T2): a duplicate key is refused, not silently last-wins."""
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate_key")
        out[k] = v
    return out


def _refuse_constant(name):
    """Strict parse: NaN, Infinity and -Infinity are refused."""
    raise ValueError("non_finite_constant")


class Decision(dict):
    """verdict 'serve' or 'refuse'; reason; plus, on serve: bind_address, allow, ends_at, new_mark (expires_at, plan_id)."""


def _refuse(reason: str) -> Decision:
    return Decision(verdict="refuse", reason=reason, new_mark=None)


def _single_overlay_32(addr: Any) -> Optional[str]:
    try:
        ip = ipaddress.ip_address(str(addr))
    except ValueError:
        return None
    if ip.version != 4 or ip not in OVERLAY_NET or ip in (OVERLAY_NET.network_address, OVERLAY_NET.broadcast_address):
        return None
    return str(ip)


def decide(envelope_bytes: bytes, *, trusted_keys: Dict[str, str], own_node_id: str, own_role: str,
           own_runtime_set_digest: str, now: float, revoked_ids: Iterable[str] = (),
           newest_accepted: Optional[Tuple[int, str]] = None) -> Decision:
    """newest_accepted: (expires_at, plan_id) of this node's newest accepted plan, or None when the state file is
    missing or unreadable (R2). The function never reads or writes a file (R3)."""
    # 1. size cap, strict parse, the envelope shape
    if len(envelope_bytes) > MAX_ENVELOPE_BYTES:
        return _refuse("too_large")
    try:
        env = json.loads(envelope_bytes.decode("utf-8"), object_pairs_hook=_no_duplicate_keys,
                         parse_constant=_refuse_constant)
    except (UnicodeDecodeError, ValueError):
        return _refuse("bad_envelope")
    if not isinstance(env, dict) or set(env) != {"plan", "sig", "kid"}:
        return _refuse("bad_envelope")
    body = env["plan"]
    # 2. the signature, before any field is acted on (the same primitive as verify_plan: over canonical(body))
    try:
        V._verify_sig(body, env["sig"], env["kid"], trusted_keys)
    except V.PlanRejected as e:
        return _refuse("untrusted_kid" if str(e) == "plan_key_not_trusted" else "bad_signature")
    # 3. the closed schema, then kind; then superseded (step 3(iii))
    try:
        V.validate_body(body)
    except V.PlanRejected:
        return _refuse("bad_schema")
    if body["kind"] != "serve":
        return _refuse("unknown_kind")
    exp = int(body["expires_at"])
    plan_id = str(body["plan_id"])
    if newest_accepted is None:                       # R2: state missing or unreadable
        if exp - now < FRESH_RECOVERY_S:
            return _refuse("state_unreadable")
    else:
        old_exp, old_id = newest_accepted
        if exp < old_exp or (exp == old_exp and plan_id != old_id):
            return _refuse("superseded")
    # 4. role: this node is a stage, and the plan names it as one
    members = {str(m["node_id"]): m for m in body["members"]}
    if own_role != "stage" or body["coordinator"] == own_node_id:
        return _refuse("role_not_stage")
    # 5. binding
    if own_node_id not in members:
        return _refuse("not_this_node")
    # 6. runtime set
    if body.get("runtime_set") != own_runtime_set_digest:
        return _refuse("runtime_set_mismatch")
    # 7. members digest: the closed schema carries no digest field, so there is nothing to compare (noted in the contract)
    # 8. coordinator: exactly one, a single /32 in the overlay /24
    coord = members.get(str(body["coordinator"]))
    if coord is None:
        return _refuse("coordinator_missing")
    coord_addr = _single_overlay_32(coord.get("overlay_ip"))
    if coord_addr is None:
        return _refuse("bad_address")
    # 9. bind address: this node's own overlay /32 from the plan
    bind = _single_overlay_32(members[own_node_id].get("overlay_ip"))
    if bind is None:
        return _refuse("bad_address")
    # 10. own address is in the plan's members: checked by 5
    # 11. revocation
    if plan_id in set(revoked_ids):
        return _refuse("revoked")
    # 12. lifetime cap on the remaining life at now
    if exp - now > MAX_REMAINING_S:
        return _refuse("lifetime_too_long")
    # 13. validity: now < expires_at, no start field, no tolerance
    if now >= exp:
        return _refuse("expired")
    # the decision: the mark advances only on serve (R1); the helper persists it before opening the port (R3)
    new_mark = (exp, plan_id)
    return Decision(verdict="serve", reason="serve", bind_address=bind, allow=[coord_addr], ends_at=exp, new_mark=new_mark)
