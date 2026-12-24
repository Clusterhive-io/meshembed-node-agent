"""WIN-OTA-HELPER-SELF-KILL C1: sweep pip's stash of an old inference runtime when the daemon starts.

pip replaces llama_cpp by renaming the old folder to a "~" stash in site-packages. A daemon that is still running keeps
the old DLLs loaded, so the stash cannot be deleted while it runs. The daemon sweeps at its own start, before any
llama_cpp import: the old process has exited by then, so the stash is unlocked. The sweep is idempotent, so the
Windows relaunch child (restricted_relaunch) may run it again.

RUNTIME_STASH_PATTERN must stay identical to $RuntimeStashPattern in node-agent/install.ps1; the test
test_runtime_stash_sweep.py reads that line and compares the two.
"""
from __future__ import annotations

import logging
import os
import re
import shutil
import sysconfig
from typing import List, Optional

log = logging.getLogger(__name__)

# No ^ or $ here: fullmatch is used, which is the same whole-name test as the PowerShell pattern.
RUNTIME_STASH_PATTERN = r'~[-~.=%0-9]*(llama_cpp|lama_cpp|ama_cpp|ma_cpp|a_cpp|_cpp)(_python-[0-9][0-9.]*\.dist-info)?'
_STASH_RE = re.compile(RUNTIME_STASH_PATTERN, re.IGNORECASE)     # PowerShell -match is case-insensitive


def _site_packages() -> Optional[str]:
    try:
        site = sysconfig.get_paths()["purelib"]
    except Exception:  # pragma: no cover
        return None
    return site if site and os.path.isdir(site) else None


def sweep_runtime_stash(site: Optional[str] = None, when: str = "daemon start") -> List[str]:
    """Remove each matching stash directory under site-packages. Returns the names removed.

    A stash that still cannot be removed is logged as a warning and left for the next sweep. Nothing else is touched.
    """
    site = site or _site_packages()
    if not site or not os.path.isdir(site):
        return []
    removed: List[str] = []
    for name in sorted(os.listdir(site)):
        path = os.path.join(site, name)
        if not _STASH_RE.fullmatch(name) or not os.path.isdir(path):
            continue
        if os.path.islink(path) or getattr(os.path, "isjunction", lambda _p: False)(path):
            # a symlink or junction is never followed or removed: its target lies outside site-packages
            log.warning("not removing %s: it is a link, not a stash directory (%s)", name, when)
            continue
        try:
            shutil.rmtree(path)
        except OSError as exc:
            log.warning("pip's stash of an old inference runtime is still in use (%s): %s -- the next sweep removes it (%s)",
                        when, name, type(exc).__name__)
            continue
        log.info("removed pip's stash of an old inference runtime (%s): %s", when, name)
        removed.append(name)
    return removed
