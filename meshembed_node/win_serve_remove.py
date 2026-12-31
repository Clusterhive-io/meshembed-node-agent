"""The serve side's removal (developer2, 2026-12-30; MAIN 02:31:43Z, 02:34:24Z, 02:34:30Z, 02:37:19Z; auditor-3 02:34:23Z, 02:37:06Z).

The agent's own command. Without yes it PRINTS a plan and touches nothing: it does not call end_agent, end_server, sweep_ledger or
delete_profile; it only reads. With yes it removes, in this order:
  0. the way is asked ONCE, first: <local>\\MeshEmbed, serve, serve\\rt, serve\\m, serve\\s, serve\\state (win_serve_stage.link_on_the_way,
     lexists). A link anywhere on it: nothing at all is removed (link_on_the_way, exit 1). A question that cannot be asked: way_not_asked;
  1. the owner's account is asked (is_installing_account is True); then the agent ends first (end_agent); the server (end_server).
     If the agent does not end, nothing else runs (agent_did_not_end);
  2. the ledger (state\\grants.json) is swept (sweep_ledger returns the kept entry count). A failing sweep keeps the state folder's
     files as they are and the exit code is 1. grants.json and grants.bad-*.json go only when no entry is kept;
  3. rt: the set's names, the MANIFEST beside it; rt.new-<pid> and rt.old-<pid>-<8 hex> and the older sets the package knows: by their
     set names and the MANIFEST only. A person's file or folder beside ours is named and never touched; a link is named, not entered;
  4. m: <sum>.gguf, .gguf.part, .gguf.link-<digits> by whole names; s: c.sock; state: last-start, the nonce store and their .tmp;
  5. folders go only when empty: rt, m, s, state, serve, <local>\\MeshEmbed;
  6. the container's profile (MeshEmbed.Serve) by its one name, after the server is gone.
Each step has its own guard: an error in it is named with its kind, counted as left, and the run goes on with the next step.
A file in use is named and counted the same way. The exit code is 0 only when nothing of ours is left. The rows carry names only.
is_link and is_installing_account are required: no default says "no link" or "the same account"."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional

from . import win_serve_grants as G
from .win_serve_stage import OURS_GGUF, OURS_LINK, OURS_PART, link_on_the_way

LAST_START = "last-start"
SET_NAMES = ("llama-server.exe", "ggml-rpc-server.exe", "SYMLINKS.txt")
AGENT_DID_NOT_END = "agent_did_not_end"
OTHER_ACCOUNT = "other_account_or_unknown"
LINK_ON_THE_WAY = "link_on_the_way"
WAY_NOT_ASKED = "way_not_asked"
NOTHING_OF_THE_CHAT_HERE = "nothing_of_the_chat_here"


@dataclass
class Step:
    name: str
    removed: List[str] = field(default_factory=list)   # names only
    kept: List[str] = field(default_factory=list)      # names only, the reason in brackets
    paths: List[str] = field(default_factory=list)     # full paths removed: for the read-back only, never printed
    note: str = ""


@dataclass
class Result:
    yes: bool = False
    word: str = ""
    steps: List[Step] = field(default_factory=list)
    left: int = 0

    @property
    def rc(self) -> int:
        """0 only when nothing of ours is left. A word is 1, except the word that says there is nothing of the chat here (exit 0)."""
        if self.word == NOTHING_OF_THE_CHAT_HERE and self.left == 0:
            return 0
        return 0 if not self.word and self.left == 0 else 1


def _new_re(set_name: str) -> "re.Pattern[str]":
    return re.compile(rf"^{re.escape(set_name)}\.new-\d+$")


def _old_re(set_name: str) -> "re.Pattern[str]":
    return re.compile(rf"^{re.escape(set_name)}\.old-\d+-[0-9a-f]{{8}}$")


def _ledger_count(path: Path) -> Optional[int]:
    """Plan only: the number of entries in the ledger, read and not changed. None when it cannot be read."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return len(data) if isinstance(data, list) else None
    except (OSError, ValueError):
        return None


class _Run:
    def __init__(self, yes: bool, is_link: Callable[[str], bool]):
        self.yes = yes
        self._is_link = is_link
        self.failed = 0                                   # things of ours that did not go: counted into left

    def is_link(self, p: str) -> bool:
        """A question that cannot be asked is not 'no link': it is treated as one that is not ours to enter, and counted."""
        try:
            return self._is_link(p)
        except Exception:
            self.failed += 1
            return True

    def fail(self, step: Step, what: str, ex: BaseException) -> None:
        self.failed += 1
        step.kept.append(f"{what} [step stopped: {type(ex).__name__}]")

    def unlink(self, p: Path, step: Step) -> None:
        if self.is_link(str(p)):
            step.kept.append(p.name + " [a link: nothing touched]")
            return
        if self.yes:
            try:
                p.unlink()
            except FileNotFoundError:
                return
            except OSError as ex:
                self.failed += 1
                step.kept.append(p.name + f" [not removed: {type(ex).__name__}]")
                return
        step.removed.append(p.name)
        step.paths.append(str(p))

    def rmdir(self, p: Path, step: Step) -> None:
        """A folder goes when it is empty. A plan cannot know that yet: it says 'goes if nothing foreign is in it'; the foreign
        entries are named by their own steps as kept."""
        if not p.exists():
            return
        if self.is_link(str(p)):
            step.kept.append(p.name + " [a link: nothing touched]")
            return
        if not self.yes:
            step.removed.append(p.name + "/ (goes if nothing foreign is in it)")
            step.paths.append(str(p))
            return
        try:
            if any(p.iterdir()):
                step.kept.append(p.name + " [not empty]")
                return
            p.rmdir()
        except OSError as ex:
            self.failed += 1
            step.kept.append(p.name + f" [not removed: {type(ex).__name__}]")
            return
        step.removed.append(p.name + "/")
        step.paths.append(str(p))


def _first_link(way: Iterable[Path], is_link: Callable[[str], bool]) -> Optional[Path]:
    """The first link on the way, or None. The same question as the stage and the laying (win_serve_stage.link_on_the_way, lexists)."""
    for p in way:
        if link_on_the_way([p], is_link):
            return p
    return None


def _set_files_only(folder: Path, manifest_name: str, run: "_Run", st: Step) -> None:
    """A folder of ours by its form: its set files and the MANIFEST go by name; anything else stays and is named. The folder goes
    only when it is empty afterwards. Never a whole-folder removal (a person's file must survive)."""
    for p in sorted(folder.iterdir()):
        if p.name in SET_NAMES or p.name == manifest_name:
            run.unlink(p, st)
        else:
            st.kept.append(folder.name + "/" + p.name + " [not ours]")
    run.rmdir(folder, st)


def remove(paths: Dict[str, str], *, yes: bool, set_name: str, manifest_name: str, known_sets: Iterable[str],
           nonce_store_name: str, container_name: str,
           end_agent: Callable[[], bool], end_server: Callable[[], bool],
           sweep_ledger: Callable[[Path, Path], int], delete_profile: Callable[[str], bool],
           is_link: Callable[[str], bool], is_installing_account: Callable[[], Optional[bool]]) -> Result:
    """The serve side's removal. paths is ENV.serve_paths(local). Returns the Result; print rows(res) and exit with res.rc."""
    res = Result(yes=yes)
    run = _Run(yes, is_link)
    base, rt, m, s = Path(paths["base"]), Path(paths["rt"]), Path(paths["m"]), Path(paths["s"])
    state, rt_parent = base / "state", Path(paths["rt"]).parent
    known = [k for k in known_sets if k != set_name]

    # 0. the account, then the way: nothing is changed before both are answered
    try:
        if is_installing_account() is not True:
            res.word, res.left = OTHER_ACCOUNT, 1
            return res
    except Exception:
        res.word, res.left = OTHER_ACCOUNT, 1
        return res
    try:
        link = _first_link([base.parent, base, rt_parent, rt, m, s, state], is_link)
    except Exception:
        st = Step("way")
        st.kept.append("the way could not be asked: nothing removed")
        res.steps.append(st)
        res.word, res.left = WAY_NOT_ASKED, 1
        return res
    if link is not None:
        st = Step("way")
        st.kept.append(link.name + " [a link on the way: nothing at all removed]")
        res.steps.append(st)
        res.word, res.left = LINK_ON_THE_WAY, 1
        return res

    # 1. the agent, then the server
    st = Step("agent and server")
    res.steps.append(st)
    if not yes:
        st.note = "would ask the agent to end, then end the server"
    else:
        try:
            if not end_agent():
                st.note = "did not end: nothing removed"
                res.word, res.left = AGENT_DID_NOT_END, 1
                return res
            if not end_server():
                st.note = "server still running: nothing else removed"
                res.word, res.left = "server_still_running", 1
                return res
            st.note = "ended"
        except Exception as ex:
            st.note = f"agent or server not ended [{type(ex).__name__}]: nothing else removed"
            res.word, res.left = AGENT_DID_NOT_END, 1
            return res

    # 2. the ledger and its set-aside copies
    st = Step("ledger")
    res.steps.append(st)
    grants = state / G.LEDGER_NAME
    ledger_clear, ledger_failed = False, False
    try:
        bads = sorted(state.glob("grants.bad-*.json")) if state.is_dir() else []
        if not yes:
            n = _ledger_count(grants) if grants.exists() else 0
            st.note = f"would sweep the ledger ({n if n is not None else 'unreadable'} entries); a kept entry keeps the file"
            if grants.exists():
                st.removed.append(G.LEDGER_NAME + " (when no entry is kept)")
            for b in bads:
                st.removed.append(b.name + " (when no entry is kept)")
        else:
            kept_entries = sweep_ledger(state, m)
            if kept_entries:
                st.kept.append(G.LEDGER_NAME + f" [{kept_entries} entr(y/ies) kept]")
                for b in bads:
                    st.kept.append(b.name + " [kept with the ledger]")
            else:
                ledger_clear = True
                if grants.exists():
                    run.unlink(grants, st)
                for b in bads:
                    run.unlink(b, st)
    except Exception as ex:
        ledger_failed = True
        run.fail(st, "the ledger", ex)

    # 3. rt, its MANIFEST, the new- and old- folders and the older sets: by their set names only
    st = Step("rt")
    res.steps.append(st)
    try:
        if rt.is_dir():
            for p in sorted(rt.iterdir()):
                if p.name in SET_NAMES:
                    run.unlink(p, st)
                else:
                    st.kept.append(p.name + " [not ours]")
            run.rmdir(rt, st)
    except Exception as ex:
        run.fail(st, "rt", ex)
    try:
        manifest = rt_parent / manifest_name
        if manifest.exists():
            run.unlink(manifest, st)
    except Exception as ex:
        run.fail(st, "the MANIFEST", ex)
    try:
        if rt_parent.is_dir():
            for p in sorted(rt_parent.iterdir()):
                if p.name in (rt.name, manifest_name) or p.name in known or p.name in {f"{k}.sha256" for k in known}:
                    continue
                ours_form = _new_re(set_name).match(p.name) or _old_re(set_name).match(p.name)
                if not (p.is_dir() and ours_form):
                    st.kept.append(p.name + " [not ours]")
                elif run.is_link(str(p)):
                    st.kept.append(p.name + " [a link: nothing touched]")
                else:
                    _set_files_only(p, manifest_name, run, st)
    except Exception as ex:
        run.fail(st, "the new- and old- folders", ex)
    for old in known:
        try:
            folder = rt_parent / old
            if folder.is_dir():
                if run.is_link(str(folder)):
                    st.kept.append(folder.name + " [a link: nothing touched]")
                else:
                    _set_files_only(folder, manifest_name, run, st)
            old_manifest = rt_parent / (old + ".sha256")
            if old_manifest.exists():
                run.unlink(old_manifest, st)
        except Exception as ex:
            run.fail(st, "an older set", ex)
    try:
        if rt_parent.name == "rt":
            run.rmdir(rt_parent, st)
    except Exception as ex:
        run.fail(st, "the rt folder", ex)

    # 4. m, s, state. A failed ledger sweep keeps the state folder's files as they are.
    st = Step("m, s and state")
    res.steps.append(st)
    try:
        if m.is_dir():
            for p in sorted(m.iterdir()):
                if OURS_GGUF.match(p.name) or OURS_PART.match(p.name) or OURS_LINK.match(p.name):
                    run.unlink(p, st)
                else:
                    st.kept.append(p.name + " [not ours]")
            run.rmdir(m, st)
    except Exception as ex:
        run.fail(st, "m", ex)
    try:
        sock = s / "c.sock"
        if sock.exists() or sock.is_symlink():
            run.unlink(sock, st)
        if s.is_dir():
            for p in sorted(s.iterdir()):
                if p.name != "c.sock":
                    st.kept.append(p.name + " [not ours]")
            run.rmdir(s, st)
    except Exception as ex:
        run.fail(st, "s", ex)
    try:
        if state.is_dir():
            if ledger_failed:
                st.kept.append("state [the ledger sweep failed: its files stay]")
            else:
                for name in (LAST_START, LAST_START + ".tmp", nonce_store_name, nonce_store_name + ".tmp", G.LEDGER_NAME + ".tmp"):
                    if (state / name).exists():
                        run.unlink(state / name, st)
                for p in sorted(state.iterdir()):
                    if p.exists() and p.name not in (LAST_START, nonce_store_name, G.LEDGER_NAME) and not p.name.startswith("grants.bad-"):
                        st.kept.append(p.name + " [not ours]")
                run.rmdir(state, st)
    except Exception as ex:
        run.fail(st, "state", ex)

    # 5. the folders above, only when empty
    st = Step("folders")
    res.steps.append(st)
    try:
        # what is left directly in serve is named, one by one (auditor-3 04:55:48Z, 1): ours are named by their own steps
        if base.is_dir():
            for p in sorted(base.iterdir()):
                if p.name not in ("rt", "m", "s", "state"):
                    st.kept.append(p.name + " [not ours]")
        run.rmdir(base, st)
        if base.parent.name == "MeshEmbed":
            run.rmdir(base.parent, st)
    except Exception as ex:
        run.fail(st, "the serve folder", ex)

    # 6. the profile, after the server is gone
    st = Step("profile")
    res.steps.append(st)
    if not yes:
        st.note = f"would delete the profile {container_name}"
        st.removed.append(container_name)
    else:
        try:
            if delete_profile(container_name):
                st.removed.append(container_name)
            else:
                st.kept.append(container_name + " [profile not deleted]")
                run.failed += 1
        except Exception as ex:
            run.fail(st, container_name, ex)

    if not yes:
        res.left = sum(len(x.removed) for x in res.steps)           # the plan: what would go
    else:
        try:
            res.left = _ours_on_disk(base, rt, m, state, set_name, manifest_name, known, nonce_store_name, ledger_clear, run) + run.failed
        except Exception:
            res.left = run.failed + 1                              # the count itself could not be made: not clean
    return res


def _ours_on_disk(base: Path, rt: Path, m: Path, state: Path, set_name: str, manifest_name: str, known: Iterable[str],
                  nonce_store_name: str, ledger_clear: bool, run: "_Run") -> int:
    """After a run: how many things of ours are still on disk, by their own names. A foreign file is not ours and is not counted;
    a link is not entered (so nothing behind it is counted)."""
    n = 0
    rt_parent = rt.parent
    if rt.is_dir() and not run.is_link(str(rt)):
        n += sum(1 for p in rt.iterdir() if p.name in SET_NAMES)
    if (rt_parent / manifest_name).exists():
        n += 1
    if rt_parent.is_dir():
        for folder in (p for p in rt_parent.iterdir() if p.is_dir()):
            if run.is_link(str(folder)):
                continue
            if _new_re(set_name).match(folder.name) or _old_re(set_name).match(folder.name) or folder.name in known:
                n += sum(1 for p in folder.iterdir() if p.name in SET_NAMES or p.name == manifest_name)
    if m.is_dir() and not run.is_link(str(m)):
        n += sum(1 for p in m.iterdir() if OURS_GGUF.match(p.name) or OURS_PART.match(p.name) or OURS_LINK.match(p.name))
    if (base / "s" / "c.sock").exists():
        n += 1
    if state.is_dir() and not run.is_link(str(state)):
        for name in (LAST_START, nonce_store_name, G.LEDGER_NAME):
            if (state / name).exists():
                n += 1
        if not ledger_clear:
            n += sum(1 for _ in state.glob("grants.bad-*.json"))
    return n


def rows(res: Result) -> List[str]:
    """The printed rows: one per step, the names and the note. Names only, never a path. A plan says 'would remove' and changes
    nothing; a run says 'removed'."""
    verb = "removed" if res.yes else "would remove"
    out = []
    for st in res.steps:
        out.append(f"{st.name}: {verb} {len(st.removed)}, kept {len(st.kept)}" + (f" ({st.note})" if st.note else ""))
        for r in st.removed:
            out.append(f"  {verb}: {r}")
        for k in st.kept:
            out.append(f"  kept: {k}")
    if res.word:
        out.append(f"stopped: {res.word}")
    out.append(f"left of ours: {res.left}")
    if not res.yes:
        out.append("Nothing was changed. To remove, add --yes.")
    return out
