"""The one joining function of the Windows launcher (orchestrator 03:58:58Z, auditor-3 03:07:33Z): build_node_launcher gives the
Launcher with EVERY argument set, from the folder, the source of the limits and the clocks. Every row goes through it; no row
puts pieces together itself. The Windows calls are behind api0 (before a start) and api_for (the start); look is handed in
until win_launch_look is in (then the default)."""
import ntpath
import os
from typing import Any, Callable, Dict, Optional

from meshembed_node import win_launch_env as ENV
from meshembed_node import win_launch_health as H
from meshembed_node import win_launch_manifest as M
from meshembed_node import win_launch_pieces as PC
from meshembed_node import win_launch_rights as RIGHTS
from meshembed_node.win_launch_rate import StartRate
from meshembed_node import win_launch_winapi as WA
from meshembed_node import win_launcher as L
from meshembed_node import win_launch_watch as WT
from meshembed_node.win_serve_platform import renew_same

STATE_NAME = "state"          # the agent's own folder for the number store: under the base, which the container is granted nothing on


def make_clear(paths: Dict[str, str], folder: str, api0: Any, look: Callable[[], Any],
               release: Callable[[Any], None]) -> Callable[[float, Any, Any], Dict[str, Any]]:
    """The clearing for the worker: first the question (nobody of ours is running, else nothing is cleared), then the whole
    clearing with its own rules (clear_gated), on the clock that never jumps (mono). The handles look hands back are closed here.
    Container: derived, never made (auditor-3 04:02:17Z, 5). A container that could not be asked is NOT 'nothing there': the
    socket folder is cleared all the same, and the clearing refuses rights_not_removed (auditor MAIN 04:02:34Z). Only the numbers
    of 'no profile yet' (WA.PROFILE_NOT_THERE_CODES, to be read on a runner) mean there is nothing in the container."""
    base, rt, m, s = paths["base"], paths["rt"], paths["m"], paths["s"]
    packages = ntpath.join(folder, "Packages")
    moniker = ENV.CONTAINER_NAME                       # the profile's own name, as the rows clear it (green on Windows)

    def clear(budget: float, clock_: Callable[[], float], mono_: Callable[[], float]) -> Dict[str, Any]:
        kind, items = look()
        for it in list(items or []):
            release(it)
        server_gone = kind == "none"
        until = mono_() + budget
        clear_one = WA.clear_one_for(api0)             # handed in as it is: clear_gated calls it with four arguments

        def run(container_folder: Optional[str], exists: bool) -> Dict[str, Any]:
            return RIGHTS.clear_gated(server_gone, base, rt, m, s, container_folder, packages, moniker, exists,
                                      api0.is_link, clear_one, until=until, clock=mono_)

        def could_not_ask() -> Dict[str, Any]:
            run(None, False)                           # the socket folder is cleared all the same
            raise RIGHTS.RightsRefused(RIGHTS.WORD_REMOVED, "the container could not be asked; its folder is left as it is")

        try:
            ub, sid = WA.derive_container(ENV.CONTAINER_NAME)
        except WA.ContainerError as ex:
            if ex.code in WA.PROFILE_NOT_THERE_CODES:
                return run(None, False)                # no profile yet: nothing in the container
            return could_not_ask()
        except OSError:
            return could_not_ask()
        try:
            container_folder = WA.container_folder(ub, sid)
        except WA.ContainerError as ex:                    # the second question too: 'no profile yet' is named here as well
            if ex.code in WA.PROFILE_NOT_THERE_CODES:
                return run(None, False)
            return could_not_ask()
        except OSError:
            return could_not_ask()
        exists = os.path.isdir(RIGHTS.long_path(container_folder))
        return run(container_folder, exists)
    return clear


def model_forget_for() -> Any:
    """forget_cache(sha): the cache's record of the model with this sum is thrown away (never its file), by llm's one function."""
    from meshembed_node import llm

    def forget(sha):
        spec = next((s for s in llm.load_catalog(include_serve_only=True).values() if s.sha256 == sha), None)
        if spec is not None:
            llm.forget_verified(spec)
    return forget


def model_entry_for(api0: Any, paths: Dict[str, str], state_folder: str) -> Any:
    """The model entry of this agent (piece b2), made ONCE at the build: the real grant and revoke (win_serve_rights), the ledger in
    the agent's own state folder, the cache's file of a model for the line (llm.CACHE_DIR: the one place of the cache folder), and the
    sweep at the agent's start, with m first and then the cache. The sweep never stops the start: a failure is logged (its kind only)."""
    import logging
    from pathlib import Path
    from meshembed_node import llm
    from meshembed_node import win_serve_grants as GR
    from meshembed_node import win_serve_rights as SR
    log = logging.getLogger("meshembed.win_launch_join")
    say = lambda m: log.warning("%s", m)

    def cache_path_for(sha):
        spec = next((s for s in llm.load_catalog(include_serve_only=True).values() if s.sha256 == sha), None)
        return str(llm._artifact_path(spec)) if spec is not None else None

    def grant(path, sid):                                    # the icacls path and the owner are read when the entry is used
        return SR.make_grant(RIGHTS.icacls_path(WA.windows_dir()), WA.run_icacls, api0.read_sddl)(path, sid)

    def revoke(path, sid):
        return SR.make_revoke(RIGHTS.icacls_path(WA.windows_dir()), WA.run_icacls, api0.read_sddl,
                              api0.owner_user_sid(), say=say)(path, sid)
    entry = GR.ModelEntry(GR.Ledger(Path(state_folder), say=say), grant, revoke, say, cache_path_for=cache_path_for)
    try:
        sid = WA.derive_container(ENV.CONTAINER_NAME)[1]
        entry.sweep(sid, [paths["m"], str(llm.CACHE_DIR)])
    except Exception as ex:                                  # never stops the agent's start: the kind only
        say(f"entry sweep at the start not done: {type(ex).__name__}")
    return entry


def build_node_launcher(folder: str, limits_source: Callable[[], Dict[str, Any]], clock: Callable[[], float],
                        mono: Callable[[], float], *, api0: Any, api_for: Callable[[Any], Any], sock_factory: Callable,
                        look: Optional[Callable[[], Any]] = None, open_one: Optional[Callable[[str], object]] = None,
                        expected_sum: str = ENV.SET_W_SUM) -> Any:
    """The Launcher of the worker, every argument set. sock_factory is REQUIRED (a missing one is a TypeError here, not a 'no'
    at the health probe). expected_sum is the set's own sum; only a test hands in another."""
    paths = ENV.serve_paths(folder)
    state_folder = os.path.join(paths["base"], STATE_NAME)
    if open_one is None:                                    # the default: the product's read-shared opener (auditor MAIN 06:56:04Z, 1)
        from meshembed_node import win_launch_files as FILES
        open_one = FILES.windows_open_read_shared
    if look is None:                                        # the default: the real process list (win_launch_look)
        from meshembed_node import win_launch_look as LK
        program_path = os.path.join(paths["rt"], PC.PROGRAM_NAME)
        look = LK.default_look(api0, PC.PROGRAM_NAME, program_path,
                               lambda: WA.derive_container(ENV.CONTAINER_NAME)[1])   # derived, never made (auditor-3 04:03:37Z)

    def read_figures():
        return PC.read_figures(limits_source())

    def files_for(plan):
        return M.files_for_plan(paths, plan["model_sha"], M.read_manifest_bytes(M.manifest_path(paths)), expected_sum)

    release = L.release_by(api0)
    entry = model_entry_for(api0, paths, state_folder)       # the container's entry on the model file (piece b2)
    forget_cache = model_forget_for()                        # a wrong model's cache record is thrown away (b3)
    start_server = L.make_start_server(api0=api0, api_for=api_for, read_figures=read_figures, paths=paths, local_dir=folder,
                                       files_for=files_for, keeper_factory=WT.OutputKeeper, clock=clock, open_one=open_one,
                                       state_folder=state_folder, entry=entry, forget_cache=forget_cache)
    return L.build_launcher(
        start_server,
        L.end_server_by(api0),
        L.server_gone_by(api0),
        make_clear(paths, folder, api0, look, release),
        renew_same,
        look,
        release,
        L.take_number_for(state_folder),
        lambda handle: H.probe(paths["socket"], sock_factory),
        L.stop_keeping_of,
        clock,
        mono,
        start_rate=StartRate(state_folder),            # one start a minute, asked before the number is taken (b3)
    )
