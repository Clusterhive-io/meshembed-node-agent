"""The wiring of the serve side's removal (developer2, 2026-12-30; auditor-3 02:41:16Z, 02:43:05Z; auditor MAIN 02:43:04Z).

The command LOOKS; it asks nobody to end and makes no marker. The chat ends by the owner's switch (Inference off); the task's end
(uninstall.ps1, which disables the task first, ends the program and waits, 60 s at most) ends an idle agent. So:
  - the looks, in both plan and run: the task is still enabled (task_still_enabled; a question that cannot be asked counts as
    enabled); an agent of this account is running; our server is running (each: its word; not known counts as running);
  - plan (yes False): the looks are shown; nothing is changed;
  - run: the looks must be clear, then the owner check, then the removal (win_serve_remove), then one more look at the end;
  - no serve folder at all: the profile is looked for; if it is there it is deleted (by the one name), and the word is
    NOTHING_OF_THE_CHAT_HERE with exit 0; if it is not there, the same word with exit 0.
The owner: compared by NUMBER (the owner's SID as text, from the API, never the list's text). An owner of BA (the Administrators group,
an elevated installation) counts as ours only when the serve folder lies under this account's own LOCALAPPDATA.
Every Windows call is a parameter; the real ones are wired in build_real_seams() (not written yet) and have NOT run on Windows."""
from __future__ import annotations

from pathlib import Path
from typing import Callable, Optional

from . import win_launch_env as ENV
from . import win_serve_remove as RM

TASK_STILL_ENABLED = "task_still_enabled"
AGENT_RUNNING = "agent_running"
SERVER_RUNNING = "server_running"
LOOK_NOT_KNOWN = "look_not_known"
AGENT_STILL_THERE = "agent_still_there_at_the_end"
OWNER_NOT_KNOWN = "owner_not_known"
NOTHING_OF_THE_CHAT_HERE = RM.NOTHING_OF_THE_CHAT_HERE
RUN_FIRST = "Run uninstall.ps1, it ends the program first."
ELEVATED_RERUN = "Run this again in a window opened as administrator."
NOTHING_HERE_TEXT = "nothing of the chat in this account"
ADMINISTRATORS_SID = "S-1-5-32-544"          # BA: an elevated installation's folder
HRESULT_NOT_THERE = 0x80070002               # the profile is not there (masked, see delete_serve_profile)
MASK = 0xFFFFFFFF


MINE, ELEVATED, OTHER = "mine", "elevated", "other"


def owner_is_ours(owner_number: Optional[str], my_number: Optional[str], folder: str, local_appdata: str) -> Optional[str]:
    """MINE: the owner is this account (by number). ELEVATED: the owner is BA (made by an elevated installation) and the folder lies
    under this account's own LOCALAPPDATA (given by the known-folder call, never by the environment). OTHER: another account.
    None: the question could not be asked (never 'all clean')."""
    if not owner_number or not my_number:
        return None
    if owner_number == my_number:
        return MINE
    if owner_number == ADMINISTRATORS_SID:
        if local_appdata and Path(folder).resolve().is_relative_to(Path(local_appdata).resolve()):
            return ELEVATED
        return OTHER
    return OTHER


def delete_serve_profile(name: str, delete: Callable[[str], int]) -> bool:
    """DeleteAppContainerProfile only for the one name of the serve side, the constant ENV.CONTAINER_NAME (auditor MAIN 02:43:04Z 2: a
    caller cannot pass another name). The result is masked: a negative HRESULT compares as its unsigned form. Gone = S_OK or not there."""
    if name != ENV.CONTAINER_NAME:
        return False
    return (delete(name) & MASK) in (0, HRESULT_NOT_THERE)


def _look(question: Callable[[], bool]) -> Optional[bool]:
    try:
        return bool(question())
    except Exception:
        return None


def run_remove(paths: dict, *, yes: bool, task_enabled: Callable[[], bool], agent_running: Callable[[], bool],
               server_running: Callable[[], bool], profile_present: Callable[[], bool], owner_check: Callable[[str], Optional[bool]],
               is_link: Callable[[str], bool], sweep_ledger, delete_profile: Callable[[str], int],
               end_server_required: Callable[[], bool], set_name: str, manifest_name: str, known_sets, nonce_store_name: str) -> "RM.Result":
    """The command. Looks first, both in plan and run. end_server_required is a look too (no default says 'yes')."""
    res = RM.Result(yes=yes)
    st = RM.Step("looks")
    res.steps.append(st)
    t = _look(task_enabled)
    if t is not False:
        st.kept.append("task " + ("still enabled" if t else "not known (taken as enabled)"))
        res.word, res.left = TASK_STILL_ENABLED, 1
        st.note = RUN_FIRST
        return res
    for label, q, word in (("agent", agent_running, AGENT_RUNNING), ("server", server_running, SERVER_RUNNING)):
        v = _look(q)
        if v is not False:
            st.kept.append(f"{label} " + ("running" if v else "not known (taken as running)"))
            res.word, res.left = (word if v else LOOK_NOT_KNOWN), 1
            st.note = RUN_FIRST
            return res
    if not yes:
        st.note = "no chat or program is running; the task is off"
        return _plan_rest(res, paths, set_name, manifest_name, known_sets, nonce_store_name, is_link, sweep_ledger, delete_profile)
    base = Path(paths["base"])
    if not base.exists():                                          # no serve folder: the profile is looked for, then the word
        p = _look(profile_present)
        if p is None:
            res.word, res.left = LOOK_NOT_KNOWN, 1
            return res
        if p:
            if not delete_serve_profile(ENV.CONTAINER_NAME, delete_profile):
                res.word, res.left = NOTHING_OF_THE_CHAT_HERE, 1
                st.kept.append("the profile is there and could not be deleted")
                return res
            st.removed.append(ENV.CONTAINER_NAME)
        res.word = NOTHING_OF_THE_CHAT_HERE
        res.steps[0].note = NOTHING_HERE_TEXT
        return res
    owner = owner_check(str(base))
    if owner is None:
        res.word, res.left = OWNER_NOT_KNOWN, 1
        return res
    if owner == OTHER:
        res.word, res.left = RM.OTHER_ACCOUNT, 1
        return res
    res = RM.remove(paths, yes=True, set_name=set_name, manifest_name=manifest_name, known_sets=known_sets,
                    nonce_store_name=nonce_store_name, container_name=ENV.CONTAINER_NAME,
                    end_agent=lambda: _look(agent_running) is False,
                    end_server=lambda: _look(server_running) is False and end_server_required(),
                    sweep_ledger=sweep_ledger,
                    delete_profile=lambda n: delete_serve_profile(n, delete_profile),
                    is_link=is_link, is_installing_account=lambda: True)
    if owner == ELEVATED:
        note = RM.Step("owner")
        note.note = "remark: serve folder made by an elevated installation (in this account's own LOCALAPPDATA)"
        res.steps.insert(0, note)
        if res.left > 0:
            note.kept.append(ELEVATED_RERUN)
    if res.word == "":
        if _look(agent_running) is not False or _look(task_enabled) is not False:
            st2 = RM.Step("last look")
            st2.kept.append("an agent is running or the task is on, at the end")
            st2.note = RUN_FIRST
            res.steps.append(st2)
            res.word, res.left = AGENT_STILL_THERE, max(res.left, 1)
    return res


def _plan_rest(res, paths, set_name, manifest_name, known_sets, nonce_store_name, is_link, sweep_ledger, delete_profile):
    """The plan's rows after the looks: what would go, nothing changed (RM.remove with yes False calls no changing seam)."""
    plan = RM.remove(paths, yes=False, set_name=set_name, manifest_name=manifest_name, known_sets=known_sets,
                     nonce_store_name=nonce_store_name, container_name=ENV.CONTAINER_NAME,
                     end_agent=lambda: True, end_server=lambda: True, sweep_ledger=sweep_ledger,
                     delete_profile=lambda n: True, is_link=is_link, is_installing_account=lambda: True)
    plan.steps.insert(0, res.steps[0])
    return plan
