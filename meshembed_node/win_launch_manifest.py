"""The set's MANIFEST, read and checked (auditor-3 02:06:22Z, 1; 02:06:34Z; file named after the set: 02:09:16Z, 1). The MANIFEST's own sum must be the set's constant
(win_launch_env.SET_W_SUM) before a single line is read. Its lines are "<sum>  ./<name>" (two spaces, exactly one leading "./"):
a plain name only, without '/', '\\', ':' or '..', none twice. Anything else refuses with runtime_sum_wrong. The model is not
in the MANIFEST: it comes from the plan (its sum is the plan's sha)."""
import hashlib
import os
import re
from typing import List, Optional, Sequence, Tuple

from meshembed_node import win_launch_env as ENV
from meshembed_node.win_launch_plan import LaunchRefused

LINE = re.compile(r"([0-9a-f]{64})  \./(.+)")
BAD_IN_NAME = ("/", "\\", ":", "..")


def parse(data: bytes, expected_sum: str = ENV.SET_W_SUM) -> List[Tuple[str, str]]:
    """(name, sum) for each line, in the order of the MANIFEST. Refuses (runtime_sum_wrong) on any rule broken."""
    if hashlib.sha256(data).hexdigest() != expected_sum:
        raise LaunchRefused("runtime_sum_wrong", "the MANIFEST's own sum is not the set's constant")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise LaunchRefused("runtime_sum_wrong", "the MANIFEST is not text")
    out: List[Tuple[str, str]] = []
    seen = set()
    for line in text.splitlines():
        if not line:
            continue                                     # a blank line (the file's own end) is not a file
        m = LINE.fullmatch(line)
        if m is None:
            raise LaunchRefused("runtime_sum_wrong", "a MANIFEST line is not '<sum>  ./<name>'")
        sum_, name = m.group(1), m.group(2)
        if not name or name in (".", "..") or any(bad in name for bad in BAD_IN_NAME):
            raise LaunchRefused("runtime_sum_wrong", "a MANIFEST name is not a plain file name")
        key = name.casefold()                            # Windows compares names without case
        if key in seen:
            raise LaunchRefused("runtime_sum_wrong", "a MANIFEST name is listed twice")
        seen.add(key)
        out.append((name, sum_))
    if not out:
        raise LaunchRefused("runtime_sum_wrong", "the MANIFEST lists no file")
    return out


def manifest_path(paths: dict) -> str:
    """The MANIFEST lies beside the set's folder (rt\\<set>.sha256), so the folder itself holds exactly the files of the list."""
    return os.path.join(os.path.dirname(paths["rt"]), ENV.MANIFEST_NAME)


def read_manifest_bytes(path: str) -> bytes:
    try:
        with open(path, "rb") as fh:
            return fh.read()
    except OSError as e:
        raise LaunchRefused("runtime_sum_wrong", f"the MANIFEST could not be read: {type(e).__name__}")


def files_for_plan(paths: dict, model_sha: str, manifest: bytes, expected_sum: str = ENV.SET_W_SUM) -> List[Tuple[str, str, str, str]]:
    """The compared list for windows_pieces: every file the MANIFEST names (in the set's folder), then the model (its sum is
    the plan's sha). The four words of each item are the ones the frame gives."""
    items = [(os.path.join(paths["rt"], name), sum_, "runtime_sum_wrong", "runtime_missing")   # a file taken away: its own word
             for name, sum_ in parse(manifest, expected_sum)]
    items.append((os.path.join(paths["m"], model_sha + ".gguf"), model_sha, "model_sum_wrong", "model_not_staged"))
    return items
