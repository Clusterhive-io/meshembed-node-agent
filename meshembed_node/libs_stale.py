"""OS-UPDATE-RESTARTS-AGENT (design Rev 1-4): the sign that a running program still holds a library that was replaced on disk.

A library replaced by a system update stays mapped in a running program; its file is gone from the disk, so /proc/<pid>/maps
shows the path with the suffix "(deleted)". Pure: the maps text is handed in (the caller reads /proc), so the cases are the
lines themselves. Counts only: an EXECUTABLE mapping with an inode, whose path is a library (.so or .so.N) under /lib or
/usr/lib. Semaphores (/dev/shm), /dev/zero, memfd, /tmp and non-executable files do not count."""
from __future__ import annotations

import re

_DELETED = " (deleted)"
_LIB_DIRS = ("/lib/", "/usr/lib/", "/lib64/", "/usr/lib64/")   # Fedora and its kin keep theirs in lib64
_SO = re.compile(r"\.so(\.\d+)*$")


def _is_library_sign(line: str) -> bool:
    if not line.endswith(_DELETED):
        return False
    fields = line.split(None, 5)
    if len(fields) < 6:
        return False
    perms, inode = fields[1], fields[4]
    if "x" not in perms or inode == "0":
        return False
    path = fields[5][: -len(_DELETED)].strip()
    if not path.startswith(_LIB_DIRS):
        return False
    return bool(_SO.search(path.rsplit("/", 1)[-1]))


def stale_library_loaded(maps_text: str) -> bool:
    """True iff the maps text lists a replaced library that this process still maps executable."""
    return any(_is_library_sign(line) for line in maps_text.splitlines())
