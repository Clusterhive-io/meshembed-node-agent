"""The Windows launcher, third piece (developer2, 2026-12-27, rev 5: auditor MAIN 20:52:38Z and 20:52:51Z, auditor-3 20:52:05Z).

Rights, read from the SECURITY DESCRIPTOR as SDDL (numbers; the two-letter names SDDL writes for well-known groups are mapped to
their numbers first). A descriptor that cannot be read, has no D: part, says NO_ACCESS_CONTROL, or has no entries is a refusal
in every check: it is never "gone" and never "no wide group".
- Allowed SIDs only (a closed list; anything else on a folder is foreign and refused): the container's SID (full form
  S-1-15-2-<seven numbers>), SYSTEM (S-1-5-18), Administrators (S-1-5-32-544), OWNER RIGHTS (S-1-3-4), and the owner's user SID
  (asked from Windows by the caller). ALL APPLICATION PACKAGES and the other groups are foreign.
- The container: exactly one explicit allow entry with the mask asked (RX runtime, R model, M socket) and the flags asked; an
  inherited copy of the same grant is fine; a second explicit entry or another mask is refused.
- SYSTEM, Administrators and the owner: full rights (FA), granted by number before the inheritance is cut.
- Folders under the launcher's own base, no folder inside another; links asked at every step from the base down
  (assert_no_links makes the way itself); a folder open to all is refused.
- The clearing: only the socket folder, the server's own folder and (when Windows names it) the container's folder; a start
  folder that is a link is removed as a link and not entered; links are removed as links; no recursion (an explicit stack, the
  long form of the path); a file that will not go is counted (its read-only mark is taken off first) and the clearing ends with
  rights_not_removed and the count; nothing is cleared before the server is SEEN gone.

Words (final): rights_not_set and rights_not_removed.
  rights_not_set: "The chat server's files could not be given their rights."
  rights_not_removed: "Some files of the chat server could not be cleaned up."
"""
from __future__ import annotations

import ntpath
import re
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

WORD_SET = "rights_not_set"
WORD_REMOVED = "rights_not_removed"
SENTENCE_SET = "The chat server's files could not be given their rights."
SENTENCE_REMOVED = "Some files of the chat server could not be cleaned up."
SID_FULL = re.compile(r"S-1-15-2-\d+(-\d+){6}")          # fullmatch: S-1-15-2- and exactly seven numbers, nothing after
SYSTEM_SID, ADMIN_SID, OWNER_RIGHTS_SID = "S-1-5-18", "S-1-5-32-544", "S-1-3-4"
# SDDL writes these groups as letters; they are read as their numbers
LETTERS = {"SY": SYSTEM_SID, "BA": ADMIN_SID, "OW": OWNER_RIGHTS_SID, "WD": "S-1-1-0", "BU": "S-1-5-32-545",
           "AU": "S-1-5-11", "AC": "S-1-15-2-1", "RC": "S-1-15-2-2"}
MASK = {"RX": 0x1200A9, "R": 0x120089, "M": 0x1301BF, "F": 0x1F01FF}
SDDL_CODE = {"FR": 0x120089, "FW": 0x120116, "FX": 0x1200A0, "FA": 0x1F01FF}
ALLOW = "A"
OI_CI = "OICI"


class RightsRefused(Exception):
    def __init__(self, word: str, detail: str = "") -> None:
        super().__init__(word + (f": {detail}" if detail else ""))
        self.word = word


class Entry:
    def __init__(self, ace_type: str, flags: str, mask: int, sid: str) -> None:
        self.ace_type, self.flags, self.mask, self.sid = ace_type, flags, mask, sid


def _entries(sddl: Optional[str], word: str, owner_sid: str = "") -> List[Entry]:
    """The DACL's entries. Refused (in every check) when the text is missing, has no D: part, is open to all, or has no entries."""
    if not sddl or "D:" not in sddl:
        raise RightsRefused(word, "the folder's access list could not be read")
    dacl = sddl.split("D:", 1)[1].split("S:", 1)[0]
    if "NO_ACCESS_CONTROL" in dacl:
        raise RightsRefused(word, "the folder is open to everyone")
    out: List[Entry] = []
    for part in re.findall(r"\(([^()]*)\)", dacl):
        fields = part.split(";")
        if len(fields) != 6:
            raise RightsRefused(word, "an entry cannot be read")
        ace_type, flags, rights, _obj, _inh, sid = fields
        if rights.lower().startswith("0x"):
            try:
                mask = int(rights, 16)
            except ValueError:
                mask = -1
        else:
            mask = SDDL_CODE.get(rights, -1)
        sid = LETTERS.get(sid, sid)
        if sid == "LA" and owner_sid.endswith("-500"):
            sid = owner_sid                 # the built-in Administrator account, written by its letters: the agent's own user
        out.append(Entry(ace_type, flags, mask, sid))
    if not out:
        raise RightsRefused(word, "the folder has no entries (open to everyone)")
    return out


def read_back(sddl: Optional[str], sid: str, expected_mask: int, flags: str, owner_sid: str = "") -> bool:
    """True only when readable and, for the SID: every entry an allow with the mask asked, and exactly one explicit entry (not
    inherited) with the flags asked. An inherited copy of the same grant is allowed. Unreadable = False (never good by default)."""
    try:
        mine = [e for e in _entries(sddl, WORD_SET, owner_sid) if e.sid == sid]
    except RightsRefused:
        return False
    if not mine:
        return False
    if any(e.ace_type != ALLOW or e.mask != expected_mask for e in mine):
        return False
    explicit = [e for e in mine if "ID" not in e.flags]
    return len(explicit) == 1 and explicit[0].flags == flags


def foreign_sids(sddl: Optional[str], allowed: Iterable[str], owner_sid: str = "") -> List[str]:
    """The SIDs on the folder that are not on the closed list. Unreadable = refused (raises)."""
    allowed = set(allowed)
    return sorted({e.sid for e in _entries(sddl, WORD_SET, owner_sid) if e.sid not in allowed})


def allowed_sids(container_sid: str, owner_sid: str) -> List[str]:
    return [container_sid, SYSTEM_SID, ADMIN_SID, OWNER_RIGHTS_SID, owner_sid]


def _inside(path: str, base: str) -> bool:
    p = ntpath.normcase(ntpath.normpath(path))
    b = ntpath.normcase(ntpath.normpath(base)).rstrip("\\") + "\\"
    return p.startswith(b) and p != b.rstrip("\\") and "\0" not in path


def _nested(a: str, b: str) -> bool:
    na, nb = ntpath.normcase(ntpath.normpath(a)), ntpath.normcase(ntpath.normpath(b))
    return na == nb or _inside(a, b) or _inside(b, a)


def chain_to(base: str, folder: str, word: str = WORD_SET) -> List[str]:
    """Every folder from the base down to the folder, both ends included (the way the link check walks). The word is the
    caller's: the clearing hands in rights_not_removed."""
    if not _inside(folder, base):
        raise RightsRefused(word, "a folder lies outside the launcher's own folder")
    rel = ntpath.relpath(folder, base)
    out, cur = [base], base
    for part in rel.split("\\"):
        cur = ntpath.join(cur, part)
        out.append(cur)
    return out


def assert_no_links(base: str, folders: Iterable[str], is_link: Callable[[str], bool]) -> None:
    """The way from the base to each folder is asked for every step, by this function itself (a caller cannot forget one)."""
    seen = set()
    for f in folders:
        for step in chain_to(base, f):
            if step in seen:
                continue
            seen.add(step)
            if is_link(step):
                raise RightsRefused(WORD_SET, "a folder on the way is a link")


def grant_plan(base: str, runtime_dir: str, model_dir: str, socket_dir: str,
               program: str, model_file: str) -> List[Tuple[str, str, str]]:
    """(path, kind, rights). The container's own entries; owner and system entries are added by owner_plan."""
    if not (len(base) > 3 and base[1:3] == ":\\"):
        raise RightsRefused(WORD_SET, "the launcher's own folder is not a full path")
    folders = [runtime_dir, model_dir, socket_dir]
    for f in folders:
        if not _inside(f, base):
            raise RightsRefused(WORD_SET, "a folder lies outside the launcher's own folder")
    for i, a in enumerate(folders):
        for b in folders[i + 1:]:
            if _nested(a, b):
                raise RightsRefused(WORD_SET, "two folders lie inside one another")
    if not _inside(program, runtime_dir) or not _inside(model_file, model_dir):
        raise RightsRefused(WORD_SET, "a file lies outside its folder")
    # the model FOLDER gets no entry for the container: the file is opened by its full path (auditor 01:57:20Z, 2); the rows show it.
    # The MODEL FILE is not in this plan (MAIN 19:51:06Z, auditor-3 19:49:26Z): its entry is put once, by the rights step, through
    # the entry holder (win_serve_grants.ModelEntry), and taken off when the server is gone or the start fails.
    return [(runtime_dir, "folder", "RX"), (socket_dir, "folder", "M"),
            (program, "file", "RX")]


def owner_plan(folders: Iterable[str]) -> List[Tuple[str, str, str]]:
    """SYSTEM and Administrators: full rights on each folder (granted by number, before the inheritance is cut)."""
    return [(f, "folder", "F") for f in folders]


def container_sid_ok(sid_text: str) -> bool:
    return isinstance(sid_text, str) and SID_FULL.fullmatch(sid_text) is not None


def icacls_path(windows_dir: str) -> str:
    """icacls by its full path in System32 of the folder Windows names; never by its bare name."""
    if not (len(windows_dir) > 3 and windows_dir[1:3] == ":\\"):
        raise RightsRefused(WORD_SET, "the Windows folder is not a full path")
    return ntpath.join(windows_dir, "System32", "icacls.exe")


def inheritance_args(icacls: str, paths: Iterable[str]) -> List[List[str]]:
    return [[icacls, p, "/inheritance:r"] for p in paths]


def grant_args(icacls: str, sid_text: str, plan: Iterable[Tuple[str, str, str]]) -> List[List[str]]:
    """/grant:r (replace, never add); folders inherit (OI)(CI); files carry no inheritance. Numbers only."""
    if not container_sid_ok(sid_text):
        raise RightsRefused(WORD_SET, "the container's SID is not one container's SID")
    out = []
    for path, kind, rights in plan:
        inh = "(OI)(CI)" if kind == "folder" else ""
        out.append([icacls, path, "/grant:r", f"*{sid_text}:{inh}{rights}"])
    return out


def sid_grant_args(icacls: str, sid_number: str, plan: Iterable[Tuple[str, str, str]]) -> List[List[str]]:
    """Grants to SYSTEM, Administrators or the owner, by their number."""
    return [[icacls, p, "/grant:r", f"*{sid_number}:{'(OI)(CI)' if k == 'folder' else ''}{r}"] for p, k, r in plan]


# WIRED AT THE STOP (piece b2): the model file's entry is taken off by win_serve_rights.make_revoke, through the start's entry
# holder (win_serve_grants.ModelEntry.drop) when the server is gone or the start fails. The UNINSTALL sweep is not wired yet: it
# must call the sweep before the container's profile is removed (auditor-3 19:49:15Z, d4).
def remove_args(icacls: str, sid_text: str, paths: Iterable[str]) -> List[List[str]]:
    if not container_sid_ok(sid_text):
        raise RightsRefused(WORD_REMOVED, "the container's SID is not one container's SID")
    return [[icacls, p, "/remove", f"*{sid_text}"] for p in paths]


def check_granted(sddls: Dict[str, Optional[str]], plan: Iterable[Tuple[str, str, str]], sid_text: str,
                  owner_sid: str = "") -> int:
    plan = list(plan)
    good = 0
    for path, kind, rights in plan:
        flags = OI_CI if kind == "folder" else ""
        if read_back(sddls.get(path), sid_text, MASK[rights], flags, owner_sid):
            good += 1
    if good != len(plan):
        raise RightsRefused(WORD_SET, f"{good} of {len(plan)} entries read back with the rights asked")
    return good


def check_removed(sddls: Dict[str, Optional[str]], paths: Iterable[str], sid_text: str, owner_sid: str = "") -> int:
    paths = list(paths)
    still = 0
    for p in paths:
        entries = _entries(sddls.get(p), WORD_REMOVED, owner_sid)
        if any(e.sid == sid_text for e in entries):
            still += 1
    if still:
        raise RightsRefused(WORD_REMOVED, f"{still} of {len(paths)} folders still hold the container's rights")
    return len(paths)


def clear_plan(base: str, runtime_dir: str, model_dir: str, socket_dir: str,
               container_folder: Optional[str], packages_root: str, moniker: str, container_exists: bool) -> List[str]:
    """What the clearing may empty, and nothing else: the socket folder and the container's folder. The server has no folder
    of its own any more (auditor MAIN 21:59:02Z; 16:30Z form): nothing else is named here."""
    if not _inside(socket_dir, base) or ntpath.normcase(ntpath.normpath(socket_dir)) == ntpath.normcase(ntpath.normpath(base)):
        raise RightsRefused(WORD_REMOVED, "the socket folder is not under the launcher's own folder")
    for other in (runtime_dir, model_dir):
        if _nested(socket_dir, other):
            raise RightsRefused(WORD_REMOVED, "the socket folder nests with the program or the model")
    out = [socket_dir]
    if container_folder is None:
        if container_exists:
            raise RightsRefused(WORD_REMOVED, "the container exists but its folder is not known")
    else:
        want = ntpath.normcase(ntpath.normpath(packages_root + "\\" + moniker))
        got = ntpath.normcase(ntpath.normpath(container_folder))
        if not got.startswith(want + "\\"):
            raise RightsRefused(WORD_REMOVED, "the container's folder is not the one Windows names for this container")
        out.append(container_folder)
    return out


def clear_tree(root: str, listdir: Callable[[str], List[str]], is_link: Callable[[str], bool],
               is_dir: Callable[[str], bool], remove_link: Callable[[str], None], remove_file: Callable[[str], None],
               remove_dir: Callable[[str], None], keep: Iterable[str] = (), until: Optional[float] = None,
               clock: Optional[Callable[[], float]] = None) -> Tuple[int, int]:
    """Empties root (the ROOT STAYS: it belongs to the rights or to Windows) with an explicit stack, never following a link.
    Every name is asked inside its own try: one that cannot be asked or removed is counted as failed, and the clearing goes on.
    Returns (entries removed, entries that would not go): counts only."""
    removed, failed = 0, 0

    def over() -> bool:                         # the budget (auditor MAIN 16:22/18:56Z): the rest is left, at least one
        return until is not None and clock is not None and clock() >= until

    kept = {ntpath.normcase(ntpath.normpath(k)) for k in keep}
    try:
        start_is_link = is_link(root)
    except Exception:                           # noqa: BLE001
        return 0, 1
    if start_is_link:                           # the start folder itself is a link: removed as a link, never entered
        try:
            remove_link(root)
            return 1, 0
        except Exception:                       # noqa: BLE001
            return 0, 1
    stack = [(root, False)]
    while stack:
        if over():
            failed += 1
            break
        p, done = stack.pop()
        if done:
            if p != root and ntpath.normcase(ntpath.normpath(p)) not in kept:   # a kept folder is emptied, not removed
                try:
                    remove_dir(p)
                    removed += 1
                except Exception:               # noqa: BLE001 -- counted, never the text
                    failed += 1
            continue
        try:
            names = listdir(p)
        except Exception:                       # noqa: BLE001
            failed += 1
            continue
        stack.append((p, True))
        for name in names:
            if over():
                failed += 1
                break
            q = ntpath.join(p, name)
            try:
                link = is_link(q)
                directory = (not link) and is_dir(q)
            except Exception:                   # noqa: BLE001
                failed += 1
                continue
            try:
                if link:
                    remove_link(q)
                    removed += 1
                elif directory:
                    stack.append((q, False))
                else:
                    remove_file(q)
                    removed += 1
            except Exception:                   # noqa: BLE001
                failed += 1
    return removed, failed


def _asked_link(is_link: Callable[[str], bool], path: str, word: str) -> Optional[bool]:
    """Whether a path is a link. None when the path is not there (a folder not made yet, a half-done uninstall: nothing to
    clear there). Any other error is the clearing's own refusal, with no text of the error in it."""
    try:
        return bool(is_link(path))
    except FileNotFoundError:
        return None
    except OSError:
        raise RightsRefused(word, "a folder on the way could not be asked")


def clear_gated(server_gone: bool, base: str, runtime_dir: str, model_dir: str, socket_dir: str,
                container_folder: Optional[str], packages_root: str, moniker: str, container_exists: bool,
                is_link: Callable[[str], bool], clear_one: Callable[[str, List[str]], Tuple[int, int]],
                keep: Iterable[str] = (), until: Optional[float] = None,
                clock: Optional[Callable[[], float]] = None) -> Dict[str, Any]:
    """The whole clearing, in order (auditor MAIN 22:30:19Z): FIRST the question (the server seen gone, or it raises: nothing
    is cleared); clear_plan decides what may be cleared (it raises for a wrong plan, a fault of ours); the way to each folder
    is asked from the base (or from the Packages folder for the container); a link on the way, or the folder itself a link,
    or a way that cannot be asked, is ANSWERED {link: True} with nothing deleted. A folder that is not there is nothing. Entries
    that will not go are ANSWERED in `left`, not raised. When the time (until, by clock) is over, the rest is left: at least 1.
    The time is the monotonic clock (clock, the one that never jumps), not the time of day. Answer: {"link", "left", "removed"}."""
    if not server_gone:
        raise RightsRefused(WORD_REMOVED, "the server is not seen gone; nothing is cleared")
    folders = clear_plan(base, runtime_dir, model_dir, socket_dir, container_folder, packages_root, moniker,
                         container_exists)
    linked = {"link": True, "left": 0, "removed": 0}
    present: List[str] = []
    for f in folders:
        if container_folder is not None and f == container_folder:
            way = chain_to(packages_root, f, WORD_REMOVED)            # the container's folder: asked from the Packages folder down
        else:
            way = chain_to(base, f, WORD_REMOVED)                     # the socket and the server's folder: asked from the base down
        try:
            for step in way:
                if _asked_link(is_link, step, WORD_REMOVED):
                    return dict(linked)
            if _asked_link(is_link, f, WORD_REMOVED) is None:
                continue                                              # not there: nothing to clear in it
            if _asked_link(is_link, f, WORD_REMOVED):
                return dict(linked)
        except RightsRefused:
            return dict(linked)                                       # what cannot be asked counts as the worse case
        present.append(f)
    removed, left = 0, 0
    kept = [k for k in keep]
    for n, f in enumerate(present):
        if until is not None and clock is not None and clock() >= until:
            left += max(1, len(present) - n)                          # the time is over: the rest is left, at least 1
            break
        r, fl = clear_one(f, [k for k in kept if _inside(k, f)], until, clock)
        removed += r
        left += fl
    return {"link": False, "left": left, "removed": removed}


def clearing_result(removed_failed: Tuple[int, int], server_gone: bool) -> int:
    """Kept for the counts of one folder: the question is asked in clear_gated, before any deletion."""
    if not server_gone:
        raise RightsRefused(WORD_REMOVED, "the server is not seen gone; nothing is cleared")
    removed, failed = removed_failed
    if failed:
        raise RightsRefused(WORD_REMOVED, f"{failed} entries could not be removed")
    return removed


def long_path(p: str) -> str:
    """The long form of a path (\\\\?\\), for names the short form cannot take (a dot at the end, NUL and its like)."""
    if p.startswith("\\\\?\\"):
        return p
    return "\\\\?\\" + p
