"""The command `python -m meshembed_node remove-serve [--yes]` and `remove-serve --look` (developer2, 2026-12-30; auditor-3 02:41:16Z,
02:43:05Z, 03:45:19Z; auditor MAIN 02:43:04Z, 03:39:20Z).

--look: prints the agent's and the server's state and exits 0 (nothing running), 1 (running), 2 (not known). It changes nothing.
Without --yes (and without --look): the plan and the looks. With --yes: the removal of the serve side, if the looks are clear
(win_serve_remove_wire.run_remove). Prints the rows (names only). Off Windows it refuses at once (exit 1).

The look is ONE function of process records (classify_* below), so Linux tests can call it with made-up processes. The agent is a
python or pythonw process of THIS account whose command line names meshembed_node (both forms; the process of this command is excluded
by its number only). A process of another account is not ours. A process of this account, or of unknown owner, whose command line or
path cannot be read is NOT KNOWN (taken as running by the caller). Nothing is taken for 'nobody' on a read failure."""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from . import win_serve_remove as RM
from . import win_serve_remove_wire as W

NOT_WINDOWS = "remove-serve runs on Windows only"
NOT_RUNNING, RUNNING, NOT_KNOWN = "not_running", "running", "not_known"
_AGENT_NAME = re.compile(r"^python[w]?\.exe$", re.IGNORECASE)
_SERVER_NAME = re.compile(r"^(llama-server|ggml-rpc-server)\.exe$", re.IGNORECASE)


def _same_account(user: Optional[str], me: Optional[str]) -> Optional[bool]:
    """True: this account. False: another. None: the owner cannot be read. The whole user name as Windows gives it from the process's
    token, compared without case (auditor-3 03:47:39Z, 5): 'PC\\anna' and 'OFFICE\\anna' are not the same account."""
    if not user or not me:
        return None
    return user.lower() == me.lower()


def classify_agent(records: Iterable[Dict[str, Any]], me: Optional[str], own_pid: int, own_ppid: Optional[int] = None) -> str:
    """The agent's state from process records. Records: pid, ppid, name, cmdline (None when unreadable), user (None when unknown).
    Excluded: this process by number, and its venv launcher when that launcher carries the same command line as this process (on
    Windows the venv's python.exe starts the real python.exe with the same line). Nothing else is excluded: an agent under a launcher
    counts for each process of it, which is right, both are running (auditor-3 04:06:24Z, 1)."""
    state = NOT_RUNNING
    records = list(records)
    own_cmd = next((r.get("cmdline") for r in records if r.get("pid") == own_pid), None)
    for r in records:
        if r.get("pid") == own_pid or not _AGENT_NAME.match(r.get("name") or ""):
            continue
        if own_ppid is not None and r.get("pid") == own_ppid and own_cmd is not None and r.get("cmdline") == own_cmd:
            continue
        mine = _same_account(r.get("user"), me)
        if mine is False:
            continue                                            # another account's process: not ours, does not hinder
        cmd = r.get("cmdline")
        if cmd is None:
            return NOT_KNOWN                                    # ours or unknown, and unreadable: taken as running
        if "meshembed_node" in cmd:
            return RUNNING
    return state


def classify_server(records: Iterable[Dict[str, Any]], me: Optional[str], rt: str) -> str:
    """Our server: any program whose PATH lies under this serve's rt folder (with the separator), whatever it is called. The name only
    matters when the path cannot be read: then a llama-server or ggml-rpc-server of this account (or of unknown owner) is NOT KNOWN."""
    state = NOT_RUNNING
    prefix = rt.lower().rstrip("\\") + "\\"
    for r in records:
        exe = r.get("exe")
        if exe is not None and exe.lower().startswith(prefix):
            return RUNNING
    for r in records:
        if r.get("exe") is None:
            if _SERVER_NAME.match(r.get("name") or "") and _same_account(r.get("user"), me) is not False:
                state = NOT_KNOWN if state == NOT_RUNNING else state
    return state


def look_states(records: List[Dict[str, Any]], me: Optional[str], rt: str, own_pid: int, own_ppid: Optional[int] = None):
    return classify_agent(records, me, own_pid, own_ppid), classify_server(records, me, rt)


def _ps_value(script: str, extra_env: Dict[str, str]) -> str:
    """One PowerShell answer, by its absolute System32 path; paths go in by environment variable, never into the script text."""
    root = os.environ.get("SystemRoot", "C:\\Windows")
    exe = os.path.join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    out = subprocess.run([exe, "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True, text=True, encoding="utf-8", errors="replace",
                         timeout=30, check=False, env={**os.environ, **extra_env})
    if out.returncode != 0:
        raise OSError("powershell did not answer")
    return out.stdout.strip()


TASK_SCRIPT = ("try { $t = Get-ScheduledTask -TaskName 'MeshEmbed Node' -ErrorAction Stop; [string]$t.Settings.Enabled } "
               "catch { if ($_.CategoryInfo.Category -eq 'ObjectNotFound') { 'missing' } else { throw } }")


def parse_task_state(text: str) -> bool:
    """'True' / 'False' from the task's Settings.Enabled; 'missing' (ObjectNotFound only) is False. Anything else is raised."""
    t = (text or "").strip()
    if t == "True":
        return True
    if t in ("False", "missing"):
        return False
    raise OSError("the task's state cannot be read")


def _real_records() -> List[Dict[str, Any]]:
    import psutil
    out = []
    for p in psutil.process_iter(["pid", "ppid", "name", "exe", "cmdline", "username"]):
        info = p.info
        out.append({"pid": info.get("pid"), "ppid": info.get("ppid"), "name": info.get("name"), "exe": info.get("exe"),
                    "cmdline": " ".join(info["cmdline"]) if info.get("cmdline") else None,
                    "user": info.get("username")})
    return out


def build_real_seams(serve: Dict[str, str], local: str) -> Dict[str, Any]:
    """The Windows calls. NOT run on Windows yet."""
    from . import win_launch_env as ENV
    from . import win_launch_winapi as WA
    from . import win_launch_join as J
    from . import win_launcher as L
    from . import llm
    import ctypes
    api0 = WA.WinApi()
    my_sid = api0.owner_user_sid()
    import psutil
    me = psutil.Process().username()                                  # the token's own answer, whole (not the environment)
    sid_container = WA.derive_container(ENV.CONTAINER_NAME)[1]

    def task_enabled() -> bool:
        return parse_task_state(_ps_value(TASK_SCRIPT, {}))

    def profile_present() -> bool:
        try:
            folder = WA.container_folder(ctypes.WinDLL("userenv"), sid_container)
        except WA.ContainerError as ex:
            if ex.code in WA.PROFILE_NOT_THERE_CODES:
                return False
            raise
        return os.path.isdir(folder)

    def looks():
        # the serve's rt FOLDER, one level up from the set's own folder: a server still running out of an old- or new- folder beside
        # the set is ours too (auditor-3 04:04:31Z, 11)
        rt_root = os.path.dirname(serve["rt"].rstrip("\\"))
        return look_states(_real_records(), me, rt_root, os.getpid(), psutil.Process().ppid())

    def owner_check(folder: str) -> Optional[str]:
        try:
            owner = _ps_value("(Get-Item -LiteralPath $env:MESHEMBED_P -Force).GetAccessControl()"
                              ".GetOwner([System.Security.Principal.SecurityIdentifier]).Value",
                              {"MESHEMBED_P": folder})
        except Exception:
            return None
        return W.owner_is_ours(owner, my_sid, folder, WA.known_local_appdata())

    def sweep_ledger(state: Path, m: Path) -> int:
        entry = J.model_entry_for(api0, serve, str(state))
        return entry.sweep(sid_container, [str(m), str(llm.CACHE_DIR)])

    return {"task_enabled": task_enabled, "profile_present": profile_present, "looks": looks,
            "owner_check": owner_check, "is_link": api0.is_link, "sweep_ledger": sweep_ledger,
            "delete_profile": WA.delete_profile, "set_name": ENV.SET_W_RT, "manifest_name": ENV.MANIFEST_NAME,
            "known_sets": [ENV.SET_W_RT], "nonce_store_name": L.NONCE_STORE_NAME}


def main(argv: List[str]) -> int:
    if sys.platform != "win32":
        print(NOT_WINDOWS)
        return 1
    from . import win_launch_env as ENV
    from . import win_launch_winapi as WA
    local = WA.known_local_appdata()
    serve = ENV.serve_paths(local)
    seams = build_real_seams(serve, local)
    if "--look" in argv:
        agent, server = seams["looks"]()
        print(f"agent: {agent}")
        print(f"server: {server}")
        try:
            print(f"profile: {'present' if seams['profile_present']() else 'absent'}")
        except Exception:
            print("profile: not_known")
        if RUNNING in (agent, server):
            return 1
        return 2 if NOT_KNOWN in (agent, server) else 0
    yes = "--yes" in argv

    def taken_as_running(state_fn):
        return lambda: state_fn() != NOT_RUNNING
    agent_state = lambda: seams["looks"]()[0]
    server_state = lambda: seams["looks"]()[1]
    res = W.run_remove(serve, yes=yes, task_enabled=seams["task_enabled"],
                       agent_running=taken_as_running(agent_state), server_running=taken_as_running(server_state),
                       profile_present=seams["profile_present"], owner_check=seams["owner_check"],
                       is_link=seams["is_link"], sweep_ledger=seams["sweep_ledger"], delete_profile=seams["delete_profile"],
                       end_server_required=lambda: True, set_name=seams["set_name"], manifest_name=seams["manifest_name"],
                       known_sets=seams["known_sets"], nonce_store_name=seams["nonce_store_name"])
    for row in RM.rows(res):
        print(row)
    return res.rc
