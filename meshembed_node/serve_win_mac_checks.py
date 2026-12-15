"""WIN-MAC-SERVE PR 2 (design rev 3 and D1-D5): the PURE checks the Windows and macOS launcher will call.

Flag off and not wired: nothing in the node calls this module yet. It starts no process, opens no socket and writes no file;
its one read is the request file named by read_request. Each function returns a named reason or raises RequestRefused, and
any doubt is a refusal (fail closed).

  - read_request: W2, the request is a reference, not trust (D2). Regular file, owner, one link, size cap, closed schema, O_NOFOLLOW.
  - trust_state_ok: W10, the node-id file, the plan key and the nonce store are not writable by the daemon account.
  - local_limits: D1, the limits come from this node's own RAM and cores, never from a plan. No plan argument exists here.
  - cap_or_refuse: D3, a cap that cannot be set or read back means no serve.
  - account_ok_at_start: D4, the model account is re-checked at every start: non-admin and no write right on its directories.
  - orphans_to_reap: D5, a model process whose job has no live owner is reaped at launcher start.
"""
from __future__ import annotations

import json
import os
import stat
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence

GIB = 1024 ** 3
REQUEST_MAX_BYTES = 4096
REQUEST_KEYS = {"action", "plan_ref"}          # closed schema: the request names a plan by reference, nothing else


class RequestRefused(Exception):
    """A named reason the request is not acted on."""


def read_request(path: str, *, expected_owner_uid: int, max_bytes: int = REQUEST_MAX_BYTES) -> Dict[str, Any]:
    """W2 (P2-1): the lstat and the open are two steps, so the opened fd is compared with the lstat result (same device and
    inode) and every check is repeated on the fd before a byte is read. A swap between the two calls is request_changed."""
    if os.name == "nt":
        raise RequestRefused("unsupported_platform")            # reparse-point checks are not built yet: fail closed
    try:
        before = os.lstat(path)
    except OSError:
        raise RequestRefused("request_missing") from None
    if not stat.S_ISREG(before.st_mode):
        raise RequestRefused("request_not_regular")
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        raise RequestRefused("request_open_refused") from None
    try:
        st = os.fstat(fd)
        if (st.st_dev, st.st_ino) != (before.st_dev, before.st_ino):
            raise RequestRefused("request_changed")
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise RequestRefused("request_not_regular")
        if st.st_uid != expected_owner_uid:
            raise RequestRefused("request_wrong_owner")
        if st.st_size > max_bytes:
            raise RequestRefused("request_too_large")
        raw = os.read(fd, max_bytes + 1)
    finally:
        os.close(fd)
    if len(raw) > max_bytes:
        raise RequestRefused("request_too_large")
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise RequestRefused("request_not_json") from None
    if not isinstance(doc, dict) or set(doc) - REQUEST_KEYS or not REQUEST_KEYS <= set(doc):
        raise RequestRefused("request_schema")
    if not isinstance(doc["action"], str) or not isinstance(doc["plan_ref"], str):
        raise RequestRefused("request_schema")
    return doc


def trust_state_ok(paths: Iterable[str], *, daemon_uid: int) -> List[str]:
    """W10 (P2-2): admin-only. On POSIX each trust input and its PARENT directory are root-owned with no group or other
    write. On Windows the check is refused (lstat's uid proves nothing there) until an ACL check exists. Returns the
    violations (empty = ok)."""
    if os.name == "nt":
        return ["unsupported_platform"]
    bad: List[str] = []
    for p in paths:
        try:
            st = os.lstat(p)
            parent = os.lstat(os.path.dirname(os.path.abspath(p)) or ".")
        except OSError:
            bad.append(f"{p}:missing")
            continue
        if not stat.S_ISREG(st.st_mode):
            bad.append(f"{p}:not_regular")
        elif st.st_uid != 0:
            bad.append(f"{p}:not_root_owned")
        elif st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            bad.append(f"{p}:group_or_other_writable")
        if parent.st_uid != 0 or parent.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            bad.append(f"{p}:parent_not_admin_only")
    return bad


def local_limits(ram_bytes: int, cores: int, available_bytes: Optional[int] = None) -> Dict[str, int]:
    """D1: the memory and CPU limits from this node's own RAM and cores. A plan has no say here (no argument for it)."""
    avail = ram_bytes if available_bytes is None else min(available_bytes, ram_bytes)
    mem_max = max(0, min(avail - GIB, (ram_bytes * 3) // 4))
    threads = max(1, min(6, cores - 2))
    return {"memory_max_bytes": mem_max, "threads": threads, "cpu_quota_percent": threads * 100}


def cap_or_refuse(job_limit_set: bool, read_back_bytes: Optional[int], want_bytes: int) -> Optional[str]:
    """D3: a cap that cannot be set, or does not read back as asked, means no serve. None when the cap holds."""
    if not job_limit_set:
        return "cap_not_applied"
    if read_back_bytes is None or read_back_bytes > want_bytes:
        return "cap_not_readable_or_wrong"
    return None


def account_ok_at_start(is_admin: bool, writable_by_model: Sequence[bool]) -> Optional[str]:
    """D4: checked at EVERY start. An admin model account, or any directory it can write, is refused."""
    if is_admin:
        return "model_account_admin"
    if any(writable_by_model):
        return "model_account_can_write"
    return None


def orphans_to_reap(model_pids: Mapping[int, str], live_jobs: Iterable[str]) -> List[int]:
    """D5: model processes whose job id has no live owner. The launcher reaps these at start."""
    live = set(live_jobs)
    return sorted(pid for pid, job in model_pids.items() if job not in live)
