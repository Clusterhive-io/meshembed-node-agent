"""The first breath's look (auditor-3 02:10:08Z, look): ONE snapshot of the processes of our program's name. A process is ours
only when BOTH its path and its container agree with ours (win_first_breath.classify). Access denied on a process of the same
name = not ours and not readable (a foreign answer), never an error that ends the look. A process that ended between the list
and the opening is 'gone', no error. If the snapshot itself fails, the look RAISES: 'not known', which is never 'nobody there'.

The look closes every handle it opened that is not ours (each once). The handles of ours come back as StartHandles, with the
right to end them, so the worker's own end, gone and release functions work on them unchanged."""
import ntpath
from typing import Any, Callable, Dict, List, Tuple

from meshembed_node import win_first_breath as FB
from meshembed_node import win_launch_winapi as WA
from meshembed_node import win_launcher as L


def _same_path(a: str, b: str) -> bool:
    """Equal by the long form when Windows gives it, else by the text (auditor MAIN 04:03:07Z, 2; auditor-3 04:03:47Z)."""
    la, lb = WA.long_form(a), WA.long_form(b)
    return ntpath.normcase(ntpath.normpath(la)) == ntpath.normcase(ntpath.normpath(lb))


def look(api: Any, exe_name: str, program_path: str, our_sid: str) -> Tuple[str, List[Any]]:
    """(kind, items): kind is none | ours | foreign (the worker's words); items are the StartHandles of ours to end."""
    entries: List[Dict[str, Any]] = WA.list_processes(api, exe_name)     # raises when the snapshot fails: not known
    facts: List[FB.Facts] = []
    pid_of: Dict[Any, int] = {}
    for e in entries:
        if e["status"] == "gone":
            facts.append(FB.Facts(name=exe_name, path_readable=False, path_is_ours=False, container_readable=False,
                                  container_is_ours=False, gone=True, handle=None))
            continue
        path_ok = e["status"] == "ok"
        c_ok, sid = False, None
        if path_ok and e["handle"] is not None:
            try:
                sid = api.container_of(WA.Proc(e["handle"], None, e["pid"]))
                c_ok = True
            except OSError:
                c_ok = False
        if e["handle"] is not None:
            pid_of[e["handle"]] = e["pid"]
        facts.append(FB.Facts(name=exe_name, path_readable=path_ok,
                              path_is_ours=path_ok and _same_path(e["path"], program_path),
                              container_readable=c_ok, container_is_ours=c_ok and sid == our_sid,
                              gone=False, handle=e["handle"]))
    br = FB.breath(facts, exe_name)
    for h in br.to_close:                                   # every other handle: closed here, once
        api.close(h)
    items: List[Any] = []
    for f in br.ours:
        pid = pid_of[f.handle]
        try:
            th = WA.open_for_end(api, pid)                  # the right to end, for ours only
        except OSError as ex:
            if getattr(ex, "winerror", None) == WA.ERROR_INVALID_PARAMETER:
                api.close(f.handle)                         # ended in between (87): gone, nothing to end
                continue
            items.append(L.StartHandle(process=WA.Proc(f.handle, None, pid)))   # any other refusal: NOT gone; the limited handle
            continue                                        # is handed over, so the exit code answers and the start is refused
        api.close(f.handle)
        if api.exit_code(WA.Proc(th, None, pid)) is not None:   # ended, but still held by somebody: gone (exit code is the proof)
            api.close(th)
            continue
        items.append(L.StartHandle(process=WA.Proc(th, None, pid)))
    return br.outcome, items


def default_look(api: Any, exe_name: str, program_path: str, our_sid_of: Callable[[], str]) -> Callable[[], Tuple[str, List[Any]]]:
    """The look the worker uses: our container's SID is read at each look (the profile is the same on every start)."""
    def run() -> Tuple[str, List[Any]]:
        return look(api, exe_name, program_path, our_sid_of())
    return run
