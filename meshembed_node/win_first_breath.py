"""The first breath's look (auditor MAIN 23:05:27Z table; auditor-3 23:05:00Z): which processes are looked at, and what each is.
Pure: the facts (name, path, container, readable) come from the Windows reads; this decides. Nothing is ended here.

A process is looked at only when its file name is our program's name. Then:
  path not readable                  -> foreign (no start; the word)
  path readable, another folder       -> not ours: left alone, does not stop our start
  our path, container not readable    -> foreign
  our path, container not ours        -> foreign
  our path, our container             -> ours: ended, then cleared (with the handle it was proved on)
  another path, OUR container         -> foreign (a container that is ours is never 'not ours'; auditor MAIN 04:03:07Z, 2)
"""
from dataclasses import dataclass
from typing import Any, Iterable, List, Optional, Tuple

NOT_LOOKED_AT = "not_looked_at"
NOT_OURS = "not_ours"
FOREIGN = "foreign"
OURS = "ours"
FOREIGN_WORD = "foreign_server_left_alone"


@dataclass(frozen=True)
class Facts:
    name: str
    path_readable: bool
    path_is_ours: bool
    container_readable: bool
    container_is_ours: bool
    gone: bool = False                # ended between the list and the opening (error 87 at OpenProcess): left out (auditor-3 23:06:26Z, 2)
    handle: Any = None                # the handle the proof was read on; the ending goes by it (auditor MAIN 23:06:27Z, 1)


def classify(f: Facts, our_name: str) -> str:
    if f.gone or f.name.casefold() != our_name.casefold():
        return NOT_LOOKED_AT
    if not f.path_readable:
        return FOREIGN
    if not f.path_is_ours:
        return FOREIGN if f.container_is_ours else NOT_OURS   # our container under another path: foreign, never 'not ours' 
    if not f.container_readable:
        return FOREIGN
    return OURS if f.container_is_ours else FOREIGN


@dataclass(frozen=True)
class Breath:
    outcome: str                      # none | ours | foreign
    word: Optional[str]               # the word when a foreign server stands
    ours: Tuple[Facts, ...]           # the ones to end, by the handle they were proved on
    to_close: Tuple[Any, ...] = ()    # every other handle opened for looking: closed by the look, each once


def breath(processes: Iterable[Facts], our_name: str) -> Breath:
    verdicts: List[Tuple[str, Facts]] = [(classify(p, our_name), p) for p in processes]
    ours = tuple(p for v, p in verdicts if v == OURS)
    to_close = tuple(p.handle for v, p in verdicts if v != OURS and p.handle is not None)
    if any(v == FOREIGN for v, _ in verdicts):
        return Breath("foreign", FOREIGN_WORD, ours, to_close)
    if ours:
        return Breath("ours", None, ours, to_close)
    return Breath("none", None, (), to_close)
