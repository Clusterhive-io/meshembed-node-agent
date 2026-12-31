"""The container's entry on the agent's model file (auditor MAIN 18:12:22Z, d; 18:33:56Z; 19:51:06Z; 20:03:58Z; auditor-3 18:33:32Z,
20:03:55Z, 20:04:15Z; developer2).

The rule: the entry lives as long as the server lives. Rights belong to the FILE, not to a name: a model is a hard link, so one file
can have several names (the one in m, the one in the agent's cache).

LEDGER: our own lines on disk. A line carries every name we know of the file, the file's identity, our account (the SID the code
gives), the time, and the HOLDERS: one token per start that uses the file. A start's put adds its token and grants (a replace); its
drop takes its token off, and the file's entry goes off only when no holder is left. So a late release of an old start never strips
the entry of a newer start on the same file.

SWEEP at the agent's start (once, before any new grant) and at uninstall: (1) the lines are settled (all holders of a dead process
are gone); (2) a second net goes through the model folders, *.gguf only, and takes off OUR entry where it finds one, with or without
a line. The ledger is written only when a line has changed: a machine with nothing on it stays clean (no folder, no file).

A ledger that cannot be read is set aside under another name and named; it is never written over.

WHAT IS OURS: the entry of our own SID with our rights. Other entries on the file (SYSTEM, administrators, the owner) are never
touched. Our SID with other rights stays and is named once per start. A line of another account is struck and named.

Errors: a removal that fails keeps its line, is named once, and the sweep goes on. A start's drop never raises. No identity, no line,
no grant: GrantRefused, a word.

The rights themselves (grant, and revoke returning removed / absent / other) are injected; the Windows icacls calls are wired by the
launcher's join (win_launch_join.model_entry_for)."""
from __future__ import annotations

import json
import os
import time
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Callable, Iterable, Iterator, List, Optional, Tuple, Union

LEDGER_NAME = "grants.json"
REMOVED, ABSENT, OTHER = "removed", "absent", "other"
_NAMED_ONCE: set = set()      # a kept or failed entry is named once per agent start


class GrantRefused(OSError):
    """Word: grant_no_identity (the file is not there: no line is written and no grant is made)."""


def file_identity(path: str) -> Optional[Tuple[int, int]]:
    """(volume, file index) on Windows, (dev, inode) elsewhere; None when the name leads to nothing."""
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (st.st_dev, st.st_ino)


def _named_once(key: str, say: Callable[[str], None], message: str) -> None:
    if key not in _NAMED_ONCE:
        _NAMED_ONCE.add(key)
        say(message)


def _valid(e: object) -> bool:
    return (isinstance(e, dict) and isinstance(e.get("sid"), str) and isinstance(e.get("paths"), list)
            and bool(e["paths"]) and all(isinstance(p, str) and p for p in e["paths"])
            and isinstance(e.get("identity"), list) and len(e["identity"]) == 2
            and isinstance(e.get("holders", []), list))


class Ledger:
    """The on-disk lines of our own entries. Written as a whole through a temporary name and one rename."""

    def __init__(self, folder: Path, identity: Callable[[str], Optional[Tuple[int, int]]] = file_identity,
                 say: Optional[Callable[[str], None]] = None):
        self.folder = folder
        self.path = folder / LEDGER_NAME
        self.identity = identity
        self.say = say or (lambda m: None)

    def _set_aside(self, why: str) -> None:
        aside = self.path.with_name(f"grants.bad-{int(time.time())}.json")
        try:
            os.replace(self.path, aside)
            self.say(f"ledger {why}; set aside as {aside.name}, not written over")
        except OSError as ex:
            self.say(f"ledger {why}; not set aside: {type(ex).__name__}")

    def read(self) -> List[dict]:
        try:
            text = self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return []
        except OSError as ex:
            self.say(f"ledger unreadable: {type(ex).__name__}")
            return []
        try:
            data = json.loads(text)
        except ValueError:
            self._set_aside("damaged")
            return []
        if not isinstance(data, list):
            self._set_aside("damaged")
            return []
        good = [e for e in data if _valid(e)]
        if len(good) != len(data):
            self.say(f"ledger lines not valid: {len(data) - len(good)} dropped")
        return good

    def write(self, entries: List[dict]) -> None:
        self.folder.mkdir(parents=True, exist_ok=True)           # the folder is made only when something is written
        tmp = self.path.with_name(self.path.name + ".tmp")
        tmp.write_text(json.dumps(entries), encoding="utf-8")
        os.replace(tmp, self.path)


def _paths(p: Union[str, Iterable[str]]) -> List[str]:
    return [p] if isinstance(p, str) else [q for q in p if q]


def put_on(ledger: Ledger, paths: Union[str, Iterable[str]], sid: str, grant: Callable[[str, str], None],
           token: Optional[str] = None, clock: Callable[[], float] = time.time) -> str:
    """The line first (every name we know, the identity, our SID, this start's holder), then the grant on the file: the first name
    that exists. Returns the token."""
    names = _paths(paths)
    live = [p for p in names if ledger.identity(p) is not None]
    if not live:
        raise GrantRefused("grant_no_identity")
    ident = list(ledger.identity(live[0]))
    token = token or uuid.uuid4().hex
    entries = ledger.read()
    mine = [e for e in entries if e["sid"] == sid and list(e["identity"]) == ident]
    if mine:
        e = mine[0]
        e["paths"] = sorted(set(e["paths"]) | set(names))
        e["holders"] = list(e.get("holders", [])) + [token]
        e["when"] = clock()
    else:
        entries.append({"paths": names, "sid": sid, "identity": ident, "when": clock(), "holders": [token]})
    ledger.write(entries)
    grant(live[0], sid)                                       # a replace: granting again for a second holder is harmless
    return token


def _live(entry: dict, identity: Callable[[str], Optional[Tuple[int, int]]]) -> List[str]:
    want = tuple(entry["identity"])
    return [p for p in entry["paths"] if identity(p) == want]


def _settle(entry: dict, sid: str, ledger: Ledger, revoke: Callable[[str, str], str], say: Callable[[str], None]) -> bool:
    """True: the line may be struck. False: the entry is kept (a removal failed or other rights) and the line stays."""
    names = ", ".join(Path(p).name for p in entry["paths"])
    if entry["sid"] != sid:
        say(f"ledger line of another account struck, nothing on its file touched: {names}")
        return True
    live = _live(entry, ledger.identity)
    if not live:
        say(f"ledger line struck: no name of the file leads to it any more: {names}")
        return True
    try:
        outcome = revoke(live[0], sid)
    except Exception as ex:
        _named_once(f"err|{live[0]}|{sid}", say, f"entry not taken off on {Path(live[0]).name}: {type(ex).__name__}; line kept")
        return False
    if outcome == OTHER:
        _named_once(f"other|{live[0]}|{sid}", say, f"entry with other rights kept on {Path(live[0]).name}; not ours to remove")
        return False
    return True


def drop_token(ledger: Ledger, token: str, sid: str, revoke: Callable[[str, str], str],
               say: Callable[[str], None] = lambda m: None) -> None:
    """Takes this holder off. The file's entry goes off only when no holder is left; a line another holder still uses stays."""
    before = ledger.read()
    out = []
    for line in before:
        e = dict(line)                                        # a copy: `before` must stay the ledger as it was
        holders = list(e.get("holders", []))
        if e["sid"] != sid or token not in holders:
            out.append(e)
            continue
        holders = [h for h in holders if h != token]
        if holders:                                           # another start still holds the file: nothing is taken off
            e["holders"] = holders
            out.append(e)
            continue
        if not _settle(e, sid, ledger, revoke, say):          # the last holder: the entry goes off through the line
            e["holders"] = []
            out.append(e)
    if out != before:
        ledger.write(out)


def sweep(ledger: Ledger, sid: str, revoke: Callable[[str, str], str], say: Callable[[str], None] = lambda m: None,
          folders: Iterable[str] = ()) -> int:
    """The agent's start (before any new grant) and uninstall (before the profile). Returns the lines still kept. The ledger is
    written only when a line has changed."""
    before = ledger.read()
    keep = []
    for line in before:
        e = dict(line)
        if _settle(e, sid, ledger, revoke, say):
            continue
        e["holders"] = []                                    # nobody holds anything at the agent's start: holders of a dead process go
        keep.append(e)
    if keep != before:
        ledger.write(keep)
    for folder in folders:
        for f in sorted(Path(folder).glob("*.gguf")):
            try:
                outcome = revoke(str(f), sid)
            except Exception as ex:
                _named_once(f"err|{f}|{sid}", say, f"entry not taken off on {f.name}: {type(ex).__name__}")
                continue
            if outcome == REMOVED:
                say(f"entry of ours found on {f.name} with no line: taken off")
            elif outcome == OTHER:
                _named_once(f"other|{f}|{sid}", say, f"entry with other rights kept on {f.name}; not ours to remove")
    return len(keep)


@contextmanager
def held(ledger: Ledger, paths: Union[str, Iterable[str]], sid: str, grant: Callable[[str, str], None],
         revoke: Callable[[str, str], str], say: Optional[Callable[[str], None]] = None) -> Iterator[None]:
    """The entry is on for the run and off after it, whatever the end. The run's own error goes up; a failure to take it off is
    logged, and its line stays for the sweep. The token is made here, so a failed put is still dropped."""
    log = say or (lambda m: None)
    token = uuid.uuid4().hex
    try:
        put_on(ledger, paths, sid, grant, token=token)       # inside the try: a grant whose read-back fails is taken off too
        yield
    finally:
        try:
            drop_token(ledger, token, sid, revoke, log)
        except Exception as ex:
            log(f"entry not taken off at the end: {type(ex).__name__}; the line stays for the sweep")


class ModelEntry:
    """The model entry of this agent. Made ONCE at the build of the launcher, and the sweep runs once with it (one launcher per agent,
    auditor-3 20:04:15Z). Each start takes its own Hold: a late release of an older start never touches a newer start's entry.
    cache_path_for(sha) gives the cache's file of a model; it goes into the line with m's name, so the second net and the identity
    cover a model that was moved."""

    def __init__(self, ledger: Ledger, grant: Callable[[str, str], None], revoke: Callable[[str, str], str],
                 say: Optional[Callable[[str], None]] = None, cache_path_for: Optional[Callable[[str], Optional[str]]] = None):
        self.ledger, self.grant, self.revoke = ledger, grant, revoke
        self.say = say or (lambda m: None)
        self.cache_path_for = cache_path_for

    def hold(self, sha: Optional[str] = None) -> "Hold":
        return Hold(self, sha)

    def sweep(self, sid: str, folders: Iterable[str]) -> int:
        return sweep(self.ledger, sid, self.revoke, self.say, folders)


class Hold:
    """One start's hold on its model file: put when the rights step has the SID; drop when the server is gone or the start fails.
    A drop never raises; a failure is logged, and the line stays for the sweep."""

    def __init__(self, entry: ModelEntry, sha: Optional[str]):
        self._entry, self._sha = entry, sha
        self.token: Optional[str] = None
        self.sid: Optional[str] = None
        self.paths: List[str] = []

    def put(self, model_file: str, sid: str) -> None:
        extra: List[str] = []
        if self._entry.cache_path_for is not None and self._sha:
            cache = self._entry.cache_path_for(self._sha)
            if cache:
                extra.append(cache)
        self.sid, self.paths = sid, [model_file] + extra
        self.token = uuid.uuid4().hex                       # made BEFORE the put: a grant whose read-back raises is still dropped
        put_on(self._entry.ledger, self.paths, sid, self._entry.grant, token=self.token)

    def drop(self) -> None:
        if self.token is None or self.sid is None:
            return
        token, self.token = self.token, None
        try:
            drop_token(self._entry.ledger, token, self.sid, self._entry.revoke, self._entry.say)
        except Exception as ex:
            self._entry.say(f"entry not taken off at the end: {type(ex).__name__}; the line stays for the sweep")
