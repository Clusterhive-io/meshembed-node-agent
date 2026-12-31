"""The real grant and revoke of the container's entry on the agent's model file (piece b; auditor MAIN 18:12:22Z, d; auditor-3
18:33:32Z; orchestrator 19:46:32Z).

Built on win_launch_rights (the icacls argument lists and the reading of the access list). The two things that touch Windows are
injected: run(args) runs one icacls call; read_sddl(path) returns the file's access list as SDDL, or None when it cannot be read.
On Windows the launcher passes its own icacls runner and the SDDL reader; here they are tested with an in-memory access list.

REVOKE, the rule: only the entry of our own container SID is removed, and only when it carries exactly the rights we gave
(R on the model file). Our SID with other rights: OTHER (kept, named by the caller). No entry of ours: ABSENT. Every other entry on
the file (SYSTEM, the administrators, the owner) is never passed to icacls. The removal is read back; an entry that is still there
raises, and the sweep keeps its line."""
from pathlib import Path
from typing import Callable, Optional

from . import win_launch_rights as R
from . import win_serve_grants as G

MODEL_RIGHTS = "R"            # the rights the container gets on the model file (win_launch_rights.grant_plan)


def make_grant(icacls: str, run: Callable[[list], None], read_sddl: Callable[[str], Optional[str]]):
    """grant(path, sid): /grant:r of the container's R on the file, then read back; a read-back that differs raises."""

    def grant(path: str, sid: str) -> None:
        for args in R.grant_args(icacls, sid, [(path, "file", MODEL_RIGHTS)]):
            run(args)
        if not R.read_back(read_sddl(path), sid, R.MASK[MODEL_RIGHTS], ""):
            raise R.RightsRefused(R.WORD_SET, "the entry did not read back with the rights asked")
    return grant


def make_revoke(icacls: str, run: Callable[[list], None], read_sddl: Callable[[str], Optional[str]], owner_sid: str = "",
                say: Optional[Callable[[str], None]] = None):
    """revoke(path, sid) -> removed | absent | other. Ours is the EXPLICIT entry of our SID (no "ID" in its flags): an entry the
    file has from its folder is not ours to take off, and icacls cannot take it off (MAIN 19:49:11Z, 1). An unreadable access
    list, or an explicit entry still there after the removal, raises (the sweep keeps the line)."""
    log = say or (lambda m: None)

    def revoke(path: str, sid: str) -> str:
        entries = R._entries(read_sddl(path), R.WORD_REMOVED, owner_sid)
        mine = [e for e in entries if e.sid == sid and "ID" not in e.flags]
        inherited = [e for e in entries if e.sid == sid and "ID" in e.flags]
        if not mine:
            if inherited:
                _named_once_inherited(path, sid, log)
            return G.ABSENT
        if any(e.ace_type != R.ALLOW or e.mask != R.MASK[MODEL_RIGHTS] for e in mine):
            return G.OTHER
        for args in R.remove_args(icacls, sid, [path]):
            run(args)
        after = R._entries(read_sddl(path), R.WORD_REMOVED, owner_sid)
        if any(e.sid == sid and "ID" not in e.flags for e in after):
            raise R.RightsRefused(R.WORD_REMOVED, "the explicit entry is still there after the removal")
        return G.REMOVED
    return revoke


_INHERITED_NAMED: set = set()


def _named_once_inherited(path: str, sid: str, log: Callable[[str], None]) -> None:
    key = f"{path}|{sid}"
    if key not in _INHERITED_NAMED:
        _INHERITED_NAMED.add(key)
        log(f"an entry of ours comes from the folder of {Path(path).name}: not ours to take off; nothing done")
