"""The Windows pieces of start_server (auditor-3 01:51:09Z, 01:52:23Z, 01:57:25Z): windows_pieces gives the fifteen pieces that
win_launcher.build_steps needs (ARGS_REQUIRED). Each piece is one to three lines and calls the rule of its own module.

What comes in, and from where:
  - read_figures: a function, called again at each place that needs the machine's figures (auditor-3 01:57:25Z, 4): the
    figures are never taken once for a whole start. It reads psutil, cpu_guard, cpu_load, owner_memory and the owner's limits.
  - the folders, only from win_launch_env.serve_paths; the container's name is win_launch_env.CONTAINER_NAME;
  - the plan's fields ctx, slots, model_sha (from the signed plan, checked by serve_plan before this runs);
  - files: the list (path, sha, word, missing word) of the program and the model, already read from the set's MANIFEST by
    the caller. Reading the MANIFEST and checking it under the release key is NOT in this module.
The program and the model are built here (rt\\llama-server.exe, m\\<sha>.gguf) and must be among the compared files.
Windows calls go through api0 (before the start) and api_for(write end) (the start: WinApi takes its output handle when made)."""

import logging
import os
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Tuple

from meshembed_node import cpu_guard as CG
from meshembed_node import cpu_load as CL
from meshembed_node import owner_memory as O
from meshembed_node import win_launch_env as ENV
from meshembed_node import win_launch_files as F
from meshembed_node import win_launch_job as JOB
from meshembed_node import win_launch_plan as P
from meshembed_node import win_launch_rights as RIGHTS
from meshembed_node import win_launch_winapi as WA
from meshembed_node import win_pipe_reader as R
from meshembed_node.win_launch_plan import LaunchRefused

_log = logging.getLogger("meshembed.win_launch_pieces")

PROGRAM_NAME = "llama-server.exe"          # the one program in the set's rt folder (auditor 01:57:20Z, 1: derived, not handed in)
SYSTEM_SID = "S-1-5-18"
ADMIN_SID = "S-1-5-32-544"
MIB = 1024 * 1024
PIPE_END_WAIT_S = 2.0


@dataclass
class Figures:
    """What the machine and the owner say at one reading. Never kept from one start to the next."""
    cpu_flags: Any
    physical: int
    logical: int
    free_mb: int
    total_mb: int
    reserve_mb: int
    owner_cap_mb: Any                  # max_ram_gb in MiB; None when the owner set no cap
    owner_cap_rate: Any                # max_cpu_pct in ten-thousandths of the machine; None when not set
    owner_cores: Any = None            # the owner's core ceiling (cores_ceiling); None when none


# the limits read are the ones in read_figures; compared with the console's list in test_win_cores_limits.py (auditor-3 09:59:37Z)


def read_figures(limits: Dict[str, Any], vm=None, logical=None) -> Figures:
    """One reading of the figures. vm and logical are for tests; in the product they are read here."""
    if vm is None:
        import psutil
        vm = psutil.virtual_memory()
    logical = logical or os.cpu_count() or 1
    max_ram = limits.get("max_ram_gb")
    max_cpu = limits.get("max_cpu_pct")
    cap = P.cores_ceiling(limits, logical)
    rates = [r for r in (int(float(max_cpu) * 100) if max_cpu else None,
                         int(round(cap / logical * 10000)) if cap is not None else None) if r is not None]
    return Figures(
        cpu_flags=CG.cpu_flags(),
        physical=P.physical_or_half(CL.physical_cores(), logical),
        logical=logical,
        free_mb=int(vm.available // MIB),
        total_mb=int(vm.total // MIB),
        reserve_mb=int(O.reserve_mb(limits.get("reserve_ram_gb"))),
        owner_cap_mb=int(float(max_ram) * 1024) if max_ram else None,
        owner_cap_rate=min(rates) if rates else None,
        owner_cores=cap,
    )


def _existing(paths: List[str]) -> List[str]:
    """A folder that is not there yet is no link; it is asked for again once it is made (auditor-3 01:57:25Z, 2)."""
    return [q for q in paths if os.path.lexists(q)]


_log = logging.getLogger("meshembed.win_launch_pieces")


def _take_wrong_name_out(path: str, sha: str, forget: Any) -> None:
    """The name of a model whose sum is wrong is taken out of m by its name only, and the cache's record of that file is thrown away
    (never the file: with a link the cache's name is the same bytes, and the next ensure reads it whole once, auditor-3 20:24:02Z, 2).
    A name that cannot be removed is logged by name and kind: the stage would go on saying yes."""
    try:
        os.remove(path)
    except OSError as ex:
        _log.warning("the wrong name in m could not be removed: %s (%s)", os.path.basename(path), type(ex).__name__)
    if forget is not None:
        try:
            forget(sha)
        except Exception as ex:                       # noqa: BLE001 -- the kind only; the record stays for the next try
            _log.warning("the cache's record of a wrong model could not be forgotten: %s", type(ex).__name__)


def windows_pieces(paths: Dict[str, str], read_figures: Callable[[], Figures], *, ctx: int, slots: int, model_sha: str,
                   files: List[Tuple[str, str, str, str]], local_dir: str, api0: Any,
                   api_for: Callable[[Any], Any], open_one: Callable[[str], object],
                   still_wanted: Callable[[], bool], seconds_left: Callable[[], float], not_wanted_exc: type,
                   output_keeper: Any, entry: Any = None, forget_cache: Any = None) -> Dict[str, Callable[..., Any]]:
    """The fifteen pieces by the names of win_launcher.ARGS_REQUIRED. Nothing here starts a process: start_in_job does."""
    p = paths
    program = os.path.join(p["rt"], PROGRAM_NAME)               # the program started is this one, by construction
    model_file = os.path.join(p["m"], model_sha + ".gguf")      # and this model file, by construction
    derived: Dict[str, Any] = {}        # what one piece makes for a later one (sizes, limits, the container's SID, ...)

    def cpu_flags():
        return read_figures().cpu_flags

    def check_socket_length():
        if not ENV.socket_path_ok(p["socket"]):
            raise LaunchRefused("socket_path_too_long", "the socket's path is over 107 bytes")

    def check_links():
        RIGHTS.assert_no_links(p["base"], _existing([p["rt"], p["m"], p["s"]]), api0.is_link)

    def make_socket_folder():
        try:
            os.makedirs(p["s"], exist_ok=True)           # the clearing empties it after every end; it is never removed
        except OSError as e:
            raise LaunchRefused("socket_folder_not_made", type(e).__name__)
        RIGHTS.assert_no_links(p["base"], [p["s"]], api0.is_link)   # asked of s once more, now that it is made

    def fits_now(size_mb: int, fig: Figures) -> int:
        """The limit and the repack choice come from ONE reading, given in (auditor-3 02:02:45Z, 6)."""
        repack = P.repack_for(fig.free_mb)
        limit = P.memory_limit_mb(fig.free_mb, fig.total_mb, fig.reserve_mb, fig.owner_cap_mb)
        if not P.fits(P.need_mb(size_mb, repack), limit):
            raise LaunchRefused("model_too_big", f"needs more than the {limit} MB the machine allows now")
        return limit

    def check_model():
        try:
            size_mb = os.path.getsize(model_file) // MIB
        except OSError as e:
            raise LaunchRefused("model_not_staged", f"the model file is not there: {type(e).__name__}")
        derived["size_mb"] = size_mb
        derived["limit_mb"] = fits_now(size_mb, read_figures())   # a fresh reading when the model is checked

    def open_files(st):
        compared = [item[0] for item in files]
        if program not in compared:                             # what starts must be one of the files whose sum was compared
            raise LaunchRefused("runtime_sum_wrong", "the program to start is not among the files compared")
        if model_file not in compared:
            raise LaunchRefused("model_sum_wrong", "the model to start is not among the files compared")
        listed_sum = next(item[1] for item in files if item[0] == model_file)
        if listed_sum != model_sha:                              # the sum listed for the model must be the plan's own sha
            raise LaunchRefused("model_sum_wrong", "the sum listed for the model is not the one the plan asks for")
        try:
            st["handles"] = F.open_all(files, open_one, still_wanted, seconds_left, not_wanted_exc)
        except LaunchRefused as ex:
            if getattr(ex, "path", None) == model_file and str(ex) == F.SUM_WRONG_DETAIL:
                _take_wrong_name_out(model_file, model_sha, forget_cache)   # b3: the wrong name in m goes; the cache's record too
            raise
        # registered as a part before anything else can fail: a refused check below closes what was opened (frame's _partial)
        st.setdefault("_partial", []).append(undo_files)
        # the program's folder holds exactly the files of its list: a library laid beside the program is not loaded uncompared
        # (auditor-3 02:02:45Z, 3; page step 6)
        try:
            listing = os.listdir(p["rt"])
        except OSError as e:
            raise LaunchRefused("runtime_sum_wrong", f"the program's folder could not be read: {type(e).__name__}")
        in_rt = [os.path.basename(item[0]) for item in files if os.path.dirname(item[0]) == p["rt"]]
        F.check_folder(listing, {n: "" for n in in_rt})

    def undo_files(st):
        first = None
        for h in st.get("handles", []):                          # every close is tried; the first error is raised at the end
            try:
                h.close()
            except BaseException as ex:
                first = first or ex
        st["handles"] = []
        if first is not None:
            raise first

    def make_container():
        try:
            ub, _name, sid = WA.make_profile(ENV.CONTAINER_NAME)   # the same profile on every start (kept until uninstall)
        except OSError as e:
            raise LaunchRefused("container_not_set", f"profile: {type(e).__name__}")
        if not RIGHTS.container_sid_ok(sid):
            raise LaunchRefused("container_not_set", "the container's SID is not one we can use")
        derived.update(ub=ub, sid=sid)

    def make_temp_env(st):
        try:
            folder = WA.container_folder(derived["ub"], derived["sid"])
        except OSError as e:
            raise LaunchRefused("environment_not_clean", f"container folder: {type(e).__name__}")
        packages, moniker = os.path.dirname(os.path.dirname(folder)), os.path.dirname(folder)
        for q in _existing([local_dir, packages, moniker, folder]):    # the links on the way, before anything is made in it
            if api0.is_link(q):
                raise LaunchRefused("environment_not_clean", "a link on the way to the container's folder")
        temp = os.path.join(folder, "Temp")
        try:
            os.makedirs(temp, exist_ok=True)
        except OSError as e:
            raise LaunchRefused("environment_not_clean", f"temp folder: {type(e).__name__}")
        if api0.is_link(temp):
            raise LaunchRefused("environment_not_clean", "the temp folder is a link")
        try:
            st["env"] = ENV.build_env_block(WA.windows_dir(), local_dir, temp)
        except OSError as e:
            raise LaunchRefused("environment_not_clean", type(e).__name__)

    def set_rights():
        icacls = RIGHTS.icacls_path(WA.windows_dir())
        sid, owner = derived["sid"], api0.owner_user_sid()
        folders = [p["rt"], p["m"], p["s"]]
        grant = RIGHTS.grant_plan(p["base"], p["rt"], p["m"], p["s"], program, model_file)
        for sid_number in (owner, SYSTEM_SID, ADMIN_SID):        # granted by number FIRST, then the inheritance is cut
            for args in RIGHTS.sid_grant_args(icacls, sid_number, RIGHTS.owner_plan(folders)):
                WA.run_icacls(args)
        for args in RIGHTS.inheritance_args(icacls, folders):
            WA.run_icacls(args)
        for args in RIGHTS.grant_args(icacls, sid, grant):
            WA.run_icacls(args)
        sddls = {q: api0.read_sddl(q) for q, _k, _r in grant}
        if RIGHTS.check_granted(sddls, grant, sid, owner) != len(grant):
            raise RIGHTS.RightsRefused("rights_not_set", "the read back does not match what was asked")
        allowed = RIGHTS.allowed_sids(sid, owner)
        if any(RIGHTS.foreign_sids(sddls[q], allowed, owner) for q, _k, _r in grant):
            raise RIGHTS.RightsRefused("rights_not_set", "a SID we did not grant is on an entry")
        if entry is not None:                                   # the model file's entry: this start's hold (piece b2)
            entry.put(model_file, sid)
            # the check that the model file had before the grant left the plan (MAIN 20:03:58Z, 2): the same list, the same word
            if RIGHTS.foreign_sids(api0.read_sddl(model_file), RIGHTS.allowed_sids(sid, owner), owner):
                raise RIGHTS.RightsRefused("rights_not_set", "a SID we did not grant is on the model file")

    def check_limits():
        fig = read_figures()                                    # the second reading, minutes after the first (auditor-3 01:57:25Z, 4)
        limit = fits_now(derived["size_mb"], fig)               # and the model fits again on it, from this same reading
        derived.update(free_mb=fig.free_mb, memory_mb=limit, threads=P.threads_within(fig.physical, fig.owner_cores))
        derived["cpu_rate"] = P.processor_share(derived["threads"], fig.logical, fig.owner_cap_rate)
        if derived["memory_mb"] <= 0:
            raise LaunchRefused("job_limit_not_set", "no memory is left for the server under the reserve")

    def make_command_line(st):
        st["cmd"] = P.command_line(program, model_file, ctx, slots, derived["threads"], p["socket"], derived["free_mb"])

    def make_pipe():
        """The frame keeps this under the step's name, 'pipe'. The reader is started here: the server's output must be read
        from the first byte, or it stops after some 4 kB (auditor-3 01:57:25Z, 3)."""
        read_h, write_h = api0.make_output_pipe()
        try:
            reader = R.PipeReader(lambda n: api0.read_output(read_h, n), output_keeper)
            reader.start()
        except BaseException:
            api0.close(write_h)
            api0.close(read_h)
            raise
        return {"read": read_h, "write": write_h, "reader": reader}

    def undo_pipe(st):
        """The write end first, then the reader ends (or is left running for 2 s), then the read end: as release_once."""
        made = st.get("pipe") or {}
        if made.get("write") is not None:
            api0.close(made["write"])
            made["write"] = None
        reader = made.get("reader")
        if reader is not None and not reader.ended(PIPE_END_WAIT_S):
            _log.warning("the output pipe's reader did not end; its end is left open")   # as release_once: not closed under a reader
            return
        if made.get("read") is not None:
            api0.close(made["read"])
            made["read"] = None

    def start_in_job(st):
        made = st["pipe"]
        api = api_for(made["write"])                     # the server's output goes to the pipe's write end
        try:
            return JOB.start_in_job(api, st["cmd"], st["env"], derived["sid"], derived["memory_mb"], derived["cpu_rate"])
        finally:
            made["write"] = None                         # start closes the write end on every way out

    return {
        "cpu_flags": cpu_flags,
        "check_socket_length": check_socket_length,
        "check_links": check_links,
        "make_socket_folder": make_socket_folder,
        "check_model": check_model,
        "open_files": open_files,
        "make_container": make_container,
        "make_temp_env": make_temp_env,
        "set_rights": lambda st: set_rights(),
        "check_limits": lambda st: check_limits(),
        "make_command_line": make_command_line,
        "make_pipe": make_pipe,
        "start_in_job": start_in_job,
        "undo_pipe": undo_pipe,
        "undo_files": undo_files,
    }
