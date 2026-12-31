"""The Windows launcher, first piece (developer2, 2026-12-27, rev 3): the environment block and the socket path, pure.

The block is BUILT, never made from the agent's environment. The launcher asks Windows for its own folder
(GetSystemWindowsDirectoryW) and hands it in; from it come SystemRoot, SystemDrive (its first two characters), PATH and
ComSpec; PATHEXT is a fixed text of ours; TEMP, TMP and LOCALAPPDATA are the server's own folder. So no name or value comes
from the owner's environment (a user's own SystemRoot= would otherwise lead PATH to a folder of theirs).

The refusal word of this piece is environment_not_clean ("The server's environment could not be prepared as required").
"""
from __future__ import annotations

import ntpath
import re
from typing import Dict

ENV_LIST = ("LOCALAPPDATA", "PATH", "PATHEXT", "SystemDrive", "SystemRoot", "ComSpec", "TEMP", "TMP")
PATHEXT_FIXED = ".COM;.EXE"
SOCKET_PATH_MAX = 108                       # bytes, not characters: the UNIX socket path limit the launcher measures


class EnvironmentNotClean(Exception):
    """environment_not_clean: the server's environment could not be prepared as required; nothing is started."""
    word = "environment_not_clean"


def build_env_block(windows_dir: str, local_dir: str, temp_dir: str) -> str:
    """The block for CreateProcessW (CREATE_UNICODE_ENVIRONMENT): sorted NAME=value pairs, each ended by a NUL, and a last NUL.
    windows_dir: GetSystemWindowsDirectoryW (a full path with a drive letter). local_dir: the user's real local folder, asked
    from Windows (SHGetKnownFolderPath). temp_dir: the container's temp folder as Windows names it (GetAppContainerFolderPath
    plus \\Temp): the child's TEMP and TMP. Nothing comes from the agent's environment (rev 8 of the decision, 21:59Z)."""
    if not re.match(r"^[A-Za-z]:\\[^\0]+$", windows_dir or ""):
        raise EnvironmentNotClean("environment_not_clean: the Windows folder is not a full path with a drive letter")
    for name, value in (("the user's local folder", local_dir), ("the container's temp folder", temp_dir)):
        if not value or "\0" in value:
            raise EnvironmentNotClean(f"environment_not_clean: {name} is missing or not a plain path")
    keep = {
        "LOCALAPPDATA": local_dir, "TEMP": temp_dir, "TMP": temp_dir,
        "PATH": f"{windows_dir}\\System32;{windows_dir}",
        "PATHEXT": PATHEXT_FIXED,
        "SystemDrive": windows_dir[:2],
        "SystemRoot": windows_dir,
        "ComSpec": f"{windows_dir}\\System32\\cmd.exe",
    }
    for name, value in keep.items():
        if "\0" in value:
            raise EnvironmentNotClean("environment_not_clean: a value holds a NUL")
    block = "".join(f"{n}={keep[n]}\0" for n in sorted(keep, key=str.upper)) + "\0"
    names = [entry.split("=", 1)[0] for entry in block.split("\0") if entry]
    if sorted(names) != sorted(ENV_LIST):
        raise EnvironmentNotClean("environment_not_clean: the finished block does not have exactly the listed names")
    return block


def socket_path_ok(path: str) -> bool:
    """socket_path_too_long (rev 3, section 6): the path in UTF-8 bytes must be shorter than the UNIX socket limit.
    A name UTF-8 cannot write is False, never a crash."""
    try:
        size = len(path.encode("utf-8"))
    except UnicodeEncodeError:
        return False
    return size < SOCKET_PATH_MAX


# auditor-3 01:51:09Z: the folders are fixed, below one base in the user's own local folder; nobody else puts paths together.
# Short, because the socket path is limited to 107 bytes. The container's name is one constant of the product.
CONTAINER_NAME = "MeshEmbed.Serve"
# The certified set W's folder under rt: the first eight digits of its MANIFEST sum (auditor 01:51:53Z); a new set is laid beside
# the old one. The chain, in one sentence: the release key signs our package, the package holds this constant, the constant is
# the set's MANIFEST sum, the MANIFEST lists every file, and each file is compared by sum on the open handle.
SET_W_SUM = "798580d89c5e0ad1de74e9fa896b703f84ba265499915e140c46e5fa3694e166"   # the set's MANIFEST, docs/RECUT_W_2026-10-23.md
SET_W_RT = SET_W_SUM[:8]                    # taken from the constant, not written a second time (auditor-3 02:06:22Z, 1)
MANIFEST_NAME = SET_W_RT + ".sha256"       # beside the set's folder, named after the set (auditor 02:09:16Z, 1): a new set lays its own beside, not over


def serve_paths(local: str) -> Dict[str, str]:
    """rt\\<set eight> (the runtime program), m (models, <sha>.gguf), s (the socket folder with c.sock) below <local>\\MeshEmbed\\serve."""
    base = ntpath.join(local, "MeshEmbed", "serve")
    return {"base": base, "rt": ntpath.join(base, "rt", SET_W_RT), "m": ntpath.join(base, "m"),
            "s": ntpath.join(base, "s"), "socket": ntpath.join(base, "s", "c.sock")}

