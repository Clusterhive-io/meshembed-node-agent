"""The Windows side of the model and the program set, on the agent's disk (developer2, 2026-12-29; auditor-3 18:19:18Z: moved out
of serve_duty.py, which every Linux machine runs; no change of content in the move).

The model: the hard link into the launcher's folder m (link_model), the paced copy when no link can be made (stage_copy, with
the room check), the choice between them (stage_model), what a power cut left (clear_leftovers), the other models by name
(prune_other_models). The program set: laid at the owner's yes (lay_set). Words: NotNow (in use), NoRoom (disk), SetRefused
(archive, disk, in use)."""
from __future__ import annotations

import errno as _errno
import gzip
import hashlib
import os
import re
import shutil
import tarfile
import uuid
import zlib
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from . import serve_duty as _duty_state  # the duty's record of a refused stage (STAGE_REFUSED); no cycle: serve_duty does not import this module


class NotNow(OSError):
    """The model name in m is in use (a running server holds it): try again at the next round."""


def link_model(src: Path, dst_dir: Path, sha: str) -> Path:
    """The Windows stage (auditor-3 07:41:58Z, 13:22:45Z): the model file the agent already loaded is laid into the launcher's
    folder under its own sum as a HARD LINK: one file on the disk, no second copy. dst_dir must be there already (its rights
    are set when it is made; this function does not make it). The source must be a regular file and not a link.
    An existing name in m: if its content is the sum, it is kept; if not (a file cut short, or the old file of a cache that was
    fetched again), a new link is laid under a second name beside it and put in its place with os.replace. A name in use by a
    running server (Windows refuses) raises NotNow: tried again at the next round."""
    import stat
    st = os.lstat(src)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("the model source is not a regular file")
    if not dst_dir.is_dir():
        raise FileNotFoundError("the model folder is not there")
    dst = dst_dir / f"{sha}.gguf"
    if dst.exists() and os.path.samefile(src, dst):
        return dst                                         # nearly always: nothing is read (auditor-3 13:25:14Z)
    # any other name is replaced by a new link, nothing read: the agent compared this source just now, and the old bytes leave
    tmp = dst_dir / f"{sha}.gguf.link-{os.getpid()}"
    if tmp.exists():
        tmp.unlink()
    os.link(src, tmp)
    try:
        os.replace(tmp, dst)
    except PermissionError as ex:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise NotNow(str(ex)) from ex
    return dst


GIB = 1 << 30


class NoRoom(OSError):
    """The copy would leave less free space than the headroom: the model is not staged."""


def stage_copy(src: Path, dst_dir: Path, sha: str, *, rate_mbps: Optional[float] = None) -> Path:
    """The second way (auditor-3 07:41:58Z): no link can be made (another disk, a file system without links): a paced copy,
    under a .part name, renamed into place when it is whole; only while the free space stays above DISK_HEADROOM_GB. A name in
    use (Windows refuses the rename) raises NotNow; the .part is removed in every failing case."""
    import shutil
    import stat
    from . import llm as LLM
    from . import stage_pace as SPACE
    st = os.lstat(src)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError("the model source is not a regular file")
    if not dst_dir.is_dir():
        raise FileNotFoundError("the model folder is not there")
    free = shutil.disk_usage(str(dst_dir)).free
    if free - st.st_size < LLM.DISK_HEADROOM_GB * GIB:
        raise NoRoom("the copy would leave less free space than the headroom")
    dst = dst_dir / f"{sha}.gguf"
    tmp = dst_dir / f"{sha}.gguf.part"
    rate = SPACE.mbps() if rate_mbps is None else rate_mbps
    try:
        SPACE.copy_paced(str(src), str(tmp), rate)          # an error of the copy goes up as itself
        try:
            os.replace(tmp, dst)
        except PermissionError as ex:                       # only the rename can mean "in use"
            raise NotNow(str(ex)) from ex
    finally:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass
    return dst


# OURS (auditor MAIN 21:38:44Z, 1-2): the whole name matched, a sum of 64 lower-case hex signs; a person's own file never matches
OURS_GGUF = re.compile(r"^[0-9a-f]{64}\.gguf$")


def link_on_the_way(ways: Iterable[Path], link: Callable[[str], bool]) -> bool:
    """True when a folder on the way is a link. Only the ways that exist are asked; an error in the question propagates (the caller
    treats it as not clear). Used by the stage (serve folder, m) and the laying (serve folder, serve\\rt, rt) alike (MAIN 21:38:44Z)."""
    for way in ways:
        if os.path.lexists(str(way)) and link(str(way)):    # lexists: a link that leads nowhere is still a link (MAIN 23:19:49Z)
            return True
    return False
OURS_PART = re.compile(r"^[0-9a-f]{64}\.gguf\.part$")
OURS_LINK = re.compile(r"^[0-9a-f]{64}\.gguf\.link-\d+$")


def clear_leftovers(dst_dir: Path, link: Callable[[str], bool] = os.path.islink) -> List[str]:
    """What a power cut left: <sum>.gguf.part and <sum>.gguf.link-<pid>, by their whole names only; a link is never followed or
    removed. A name in use is skipped and named."""
    left: List[str] = []
    if not dst_dir.is_dir():
        return left
    for p in dst_dir.iterdir():
        if not (OURS_PART.match(p.name) or OURS_LINK.match(p.name)) or link(str(p)) or not p.is_file():
            continue
        try:
            p.unlink()
        except OSError:
            left.append(p.name)
    return left


def stage_model(src: Path, dst_dir: Path, sha: str, link: Callable[[str], bool] = os.path.islink) -> Path:
    """The Windows stage (auditor-3 18:14:32Z): a regular file under this sum with the SAME SIZE is taken as it is (nothing is
    read or written; the worker compares the sum before every start, and a wrong one goes). Otherwise the hard link; when no
    link can be made, the paced copy with the room check. Leftovers of a power cut are cleared first. A no-room result is
    recorded for the pool: _duty_state.STAGE_REFUSED[sha] = "disk"."""
    _duty_state.STAGE_REFUSED.pop(sha, None)                             # a new try: the record of the last refusal is taken back (auditor-3 18:17:08Z, 2)
    if dst_dir.is_dir():
        clear_leftovers(dst_dir, link)
    try:
        return link_model(src, dst_dir, sha)                 # the link first: it replaces a name that is another file (samefile)
    except NotNow:
        raise
    except OSError:
        existing = dst_dir / f"{sha}.gguf"                   # no link possible: a same-size name is taken as it is
        if dst_dir.is_dir() and existing.is_file() and not existing.is_symlink() \
                and existing.stat().st_size == os.lstat(src).st_size:
            return existing
        try:
            return stage_copy(src, dst_dir, sha)
        except NoRoom:
            _duty_state.STAGE_REFUSED[sha] = "disk"
            raise


def prune_other_models(dst_dir: Path, keep: str, link: Callable[[str], bool] = os.path.islink) -> List[str]:
    """When the model changes: the other .gguf names in the launcher's folder go, each by its own name; the one kept stays. Returns
    the names that could not go (in use)."""
    left: List[str] = []
    for p in dst_dir.iterdir():
        if not OURS_GGUF.match(p.name) or p.name == keep or link(str(p)) or not p.is_file():
            continue                                       # a person's own model, a link, or the kept name: never touched
        try:
            p.unlink()
        except OSError:
            left.append(p.name)
    return left


class SetRefused(OSError):
    """The packed set was not laid: the word says why (set_manifest_sum_wrong, set_file_sum_wrong, set_file_missing,
    set_extra_file, set_archive_refused, set_not_laid: an error of no known kind, the kind in the log). rt is left as it was."""


MAX_MEMBER_BYTES = 64 << 20        # a member of the set is a few MB; anything larger is refused before it is read


def set_present(rt: Path, names: Tuple[str, ...], manifest_name: str, expected_sum: str) -> bool:
    """The set is there when rt holds exactly the names AND the MANIFEST lies beside rt, its own sum the constant. A half state
    (a power cut between the moves) is not present: it is laid again (auditor-3 18:19:18Z, 3)."""
    import hashlib
    try:
        if not rt.is_dir() or sorted(p.name for p in rt.iterdir()) != sorted(names):
            return False
        manifest = rt.parent / f"{rt.name}.sha256"
        return manifest.is_file() and hashlib.sha256(manifest.read_bytes()).hexdigest() == expected_sum
    except OSError:
        return False


def _leftovers(base: Path, rt_name: str, link: Callable[[str], bool] = os.path.islink) -> List[Path]:
    """What a power cut left beside rt: rt.new-<pid> (ours, all of it) and rt.old-<pid> (by the set's own names only). A link is
    never a leftover: it is not followed, and not removed (auditor MAIN 21:38:44Z, 3)."""
    found = list(base.glob(f"{rt_name}.new-*")) + list(base.glob(f"{rt_name}.old-*"))
    return [p for p in found if p.is_dir() and not link(str(p))]


_NAMED_ONCE: set = set()   # a kept folder is named once per agent start (auditor MAIN 18:25:35Z, 1)
ARCHIVE_ERRORS = (tarfile.TarError, EOFError, KeyError, zlib.error, gzip.BadGzipFile)


def _take_ours(folder: Path, names: Tuple[str, ...], say: Callable[[str], None],
               link: Callable[[str], bool] = os.path.islink) -> None:
    """Removes the files named in `names` and no others, then the folder only if it is empty (rmdir). What is left stays and is
    named once per agent start. A name with a separator or '..' is never used (auditor MAIN 18:25:35Z, 2)."""
    if not folder.is_dir() or link(str(folder)):                       # a link is never a folder of ours to empty
        return
    for name in names:
        if not name or name in (".", "..") or "/" in name or "\\" in name:
            continue
        try:
            (folder / name).unlink()
        except OSError:
            pass
    try:
        folder.rmdir()
    except OSError:
        key = str(folder)
        if key not in _NAMED_ONCE:
            _NAMED_ONCE.add(key)
            left = sorted(p.name for p in folder.iterdir()) if folder.is_dir() else []
            say(f"{folder.name} kept what is not ours: {left}")


def _lay_set(packed: Path, rt: Path, expected_sum: str, names: Tuple[str, ...], manifest_name: str, *,
             server_running: Optional[Callable[[], bool]] = None,
             grant: Optional[Callable[[Path], None]] = None,
             log: Optional[Callable[[str], None]] = None,
             is_link: Optional[Callable[[str], bool]] = None) -> str:
    """Lay the packed set (the release's own archive, under the release's signature) into rt, at the owner's yes (auditor MAIN
    18:14:52Z, auditor-3 18:15:23Z, 18:19:18Z, 18:25:17Z and MAIN 18:25:35Z).

    Order: a power cut's leftovers first (an .old- with no rt goes back; a .new- is ours and goes whole; an .old- goes by the
    set's own names, then rmdir). Refused while a server runs (NotNow). The archive is unpacked into a NEW folder beside rt: only
    the names of the set, a size limit per member, the MANIFEST's own sum checked against expected_sum, each file against its
    line. The rights go to the new folder (grant) before the rename. Then rt moves aside, the new folder moves in, the MANIFEST
    goes beside rt. The old set is removed by the set's own names, then rmdir. Nothing is deleted by what a file on disk says.
    A new folder that did not move in is removed by the finally block.

    Words: set_archive_refused (broken archive, or a name outside the set), set_disk_full, set_not_laid (any other error of
    the laying; its kind is logged), and NotNow (in use: a server runs, or a move is refused). The set_manifest_sum_wrong,
    set_file_sum_wrong, set_file_missing and set_extra_file keep their own words; set_way_is_link when a folder on the way is a link."""
    base = rt.parent
    say = log or (lambda msg: None)
    names = tuple(names)
    names_all = names + (manifest_name,)
    link = is_link if is_link is not None else os.path.islink
    if link_on_the_way((base.parent, base, rt), link):         # before ANYTHING is moved or removed: serve, serve\\rt, rt (auditor-3 23:18:28Z, 2)
        raise SetRefused("set_way_is_link")
    # 1. the power cut's leftovers
    if not rt.exists():
        olds = sorted(p for p in base.glob(f"{rt.name}.old-*") if p.is_dir() and not link(str(p)))   # a link is never put back
        if olds:
            try:
                os.replace(olds[-1], rt)
            except OSError as ex:
                say(f"old set not moved back: {type(ex).__name__}")
                raise NotNow(str(ex)) from ex
    for p in _leftovers(base, rt.name, link):
        if p.name.startswith(f"{rt.name}.new-"):
            try:
                shutil.rmtree(p)                    # a .new- folder is ours, all of it
            except OSError as ex:
                say(f"not removed: {p.name}: {type(ex).__name__}")
        else:
            _take_ours(p, names_all, say, link)
    if server_running is not None and server_running():
        raise NotNow("a server runs: not now")
    new = base / f"{rt.name}.new-{os.getpid()}"
    new.mkdir(parents=True)
    moved = False
    try:
        allowed = set(names) | {manifest_name}
        try:
            with tarfile.open(packed, "r:gz") as tf:
                members = tf.getmembers()
                if len(members) > len(allowed):
                    raise SetRefused("set_archive_refused")
                for m in members:
                    if not m.isfile() or m.name not in allowed or m.size > MAX_MEMBER_BYTES:
                        raise SetRefused("set_archive_refused")
                    data = tf.extractfile(m).read()
                    try:
                        (new / m.name).write_bytes(data)
                    except OSError as ex:
                        if ex.errno in (_errno.ENOSPC, getattr(_errno, "EDQUOT", -1)):
                            raise SetRefused("set_disk_full") from ex
                        raise
        except ARCHIVE_ERRORS:
            raise SetRefused("set_archive_refused")
        manifest = new / manifest_name
        if not manifest.is_file():
            raise SetRefused("set_file_missing")
        mbytes = manifest.read_bytes()
        if hashlib.sha256(mbytes).hexdigest() != expected_sum:
            raise SetRefused("set_manifest_sum_wrong")
        listed = {}
        for ln in mbytes.decode("utf-8", "replace").splitlines():
            if not ln.strip():
                continue
            s_sum, _, name = ln.partition("  ./")
            listed[name.strip()] = s_sum.strip()
        if set(listed) != set(names):
            raise SetRefused("set_extra_file" if set(listed) - set(names) else "set_file_missing")
        for name, want in listed.items():
            path = new / name
            if not path.is_file():
                raise SetRefused("set_file_missing")
            if hashlib.sha256(path.read_bytes()).hexdigest() != want:
                raise SetRefused("set_file_sum_wrong")
        if grant is not None:
            grant(new)                                        # the rights belong on the new folder before the rename
        aside = None
        try:
            if rt.exists():
                aside = base / f"{rt.name}.old-{os.getpid()}-{uuid.uuid4().hex[:8]}"   # unique: a kept folder is never reused
                os.replace(rt, aside)
            os.replace(new, rt)
            moved = True
        except PermissionError as ex:                          # in use: undo what moved, then NotNow
            if aside is not None and aside.exists() and not rt.exists():
                try:
                    os.replace(aside, rt)
                except OSError:
                    pass
            raise NotNow(str(ex)) from ex
        except OSError as ex:
            if aside is not None and aside.exists() and not rt.exists():
                os.replace(aside, rt)                          # the old set comes back before the refusal
            if ex.errno in (_errno.ENOSPC, getattr(_errno, "EDQUOT", -1)):
                raise SetRefused("set_disk_full") from ex
            raise                                              # any other error: set_not_laid, its kind in the log
        try:
            os.replace(rt / manifest_name, base / f"{rt.name}.sha256")
        except OSError as ex:                                  # the set is in rt; the next round lays anew
            say(f"manifest not moved beside: {type(ex).__name__}")
            raise NotNow(str(ex)) from ex
        if aside is not None:
            _take_ours(aside, names_all, say, link)
        return "laid"
    finally:
        if not moved and new.is_dir():
            try:
                shutil.rmtree(new)
            except OSError as ex:
                say(f"not removed: {new.name}: {type(ex).__name__}")


def lay_set(packed: Path, rt: Path, expected_sum: str, names: Tuple[str, ...], manifest_name: str, *,
            server_running: Optional[Callable[[], bool]] = None,
            grant: Optional[Callable[[Path], None]] = None,
            log: Optional[Callable[[str], None]] = None,
            is_link: Optional[Callable[[str], bool]] = None) -> str:
    """The whole laying: an error that is neither SetRefused nor NotNow comes out as set_not_laid, with its kind in the log, so
    the caller never sees a bare OSError from here (auditor MAIN 18:25:35Z, 3). is_link: the link test of the way (MAIN 21:38:44Z)."""
    try:
        return _lay_set(packed, rt, expected_sum, names, manifest_name, server_running=server_running, grant=grant, log=log,
                        is_link=is_link)
    except (SetRefused, NotNow):
        raise
    except Exception as ex:          # any other error, whatever the injected grant raises (RightsRefused is an Exception)
        (log or (lambda msg: None))(f"set not laid: {type(ex).__name__}")
        raise SetRefused("set_not_laid") from ex
