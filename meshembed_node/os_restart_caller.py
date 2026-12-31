"""OS-UPDATE-RESTARTS-AGENT, the caller's helpers (auditor-3 23:01:02Z, auditor MAIN 23:01:04Z, 22:59:38Z).

The state file (os_restart.json, in the agent's own state folder): missing is an empty state (the first time); broken is
handed in as {"last_restart": now}, never as empty (empty means "never", and that would restart). It is written before the
process leaves, through a temporary file and os.replace; a write that fails means no leave and one line on the log.
The quiet moment needs every condition. The leave code is neither 0 nor 75 (under Restart=on-failure 0 does not restart,
and 75 means paused). systemd is known by its INVOCATION_ID, which systemd sets for the units it starts."""
from __future__ import annotations

import json
import logging
import os
from pathlib import Path
from typing import Any, Dict, Mapping

log = logging.getLogger(__name__)
LEAVE_CODE = 4                      # neither 0 (on-failure would not restart it) nor 75 (RestartPreventExitStatus: paused)


def load_state(path: Path, now: float) -> Dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):                    # ValueError covers bytes that are no text (UnicodeDecodeError) and bad JSON
        log.warning("os_restart_state_broken: the state file cannot be read; counted as just made")
        return {"last_restart": now}
    if not isinstance(data, dict):
        log.warning("os_restart_state_broken: the state file is not a mapping; counted as just made")
        return {"last_restart": now}
    return data


def save_state(path: Path, state: Mapping[str, Any]) -> bool:
    tmp = path.with_name(path.name + ".tmp")
    try:
        path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(json.dumps(dict(state)) + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        return True
    except Exception as exc:        # noqa: BLE001 - a state that cannot be written means no leave, never a crash
        log.warning("os_restart_state_error %s: the state is not saved, so no restart", type(exc).__name__)
        try:
            tmp.unlink()
        except OSError:
            pass
        return False


def quiet_moment(*, held: bool, split_share: bool, delegated: bool, between_questions: bool) -> bool:
    """No held work, no split share in use, no update of ours pending, between two questions of the chat."""
    return (not held) and (not split_share) and (not delegated) and between_questions


def under_systemd(environ: Mapping[str, str]) -> bool:
    """SYSTEMD_EXEC_PID, when present, must be this process's own number: a shell started by hand under systemd inherits
    INVOCATION_ID, and it also inherits SYSTEMD_EXEC_PID, but that number is then another process's. Without it (older
    systemd), INVOCATION_ID decides. The caller reads the state file once at the start and keeps it in memory: the disk
    is only written, so a file that cannot be read gives one warning, not one per look (auditor-3 23:48:21Z)."""
    pid = environ.get("SYSTEMD_EXEC_PID")
    if pid is not None:
        return pid == str(os.getpid())
    return bool(environ.get("INVOCATION_ID"))
