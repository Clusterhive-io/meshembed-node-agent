"""The Windows adapter of the agent (piece b5; auditor-3 20:39:10Z, auditor MAIN 18:12:22Z, 20:04:15Z, 20:28:04Z).

ONE place that makes the real adapter, and only once per process (one launcher per agent: a second call gives back the first; the
owner's switch going off and on never builds another, nor sweeps again). It is None unless this is Windows AND both switches are on
(MESHEMBED_SERVE_WIN_MAC=1 for the per-OS gate and MESHEMBED_SERVE=1 for this machine). With the switch off nothing is built and
nothing is made on the disk (the switch-off pass leaves nothing).

Its parts, all real on Windows: the launcher (win_launch_join.build_node_launcher, with WinApi, the socket factory); the stage's
catalogue and ensure (llm), the cache check (cache_file_light), the nonce store's read-only view (the same file as the take); the
laying's three parts: the packed set (the release's archive), the rights for the new folder before the rename (owner, SYSTEM and
administrators, read back), and the launcher's own has_server.

The packed set lies inside the agent's own package, beside this module, named by the set's own sum (auditor MAIN 21:14:35Z): it comes
with the signed release, so agent and set are always of one age, and it is read where it lies. If it is not there, the laying is
offered and says so in the log; nothing is laid."""
from __future__ import annotations

import logging
import os
import sys
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Optional

from meshembed_node import llm
from meshembed_node import serve_duty as SDY
from meshembed_node import win_connection as CN
from meshembed_node import win_launch_env as ENV
from meshembed_node import win_launch_health as H
from meshembed_node import win_launch_join as J
from meshembed_node import win_launch_rights as RIGHTS
from meshembed_node import win_launch_winapi as WA
from meshembed_node import win_launcher as L
from meshembed_node.win_serve_adapter import WindowsServeAdapter, cache_file_light
from meshembed_node.win_serve_platform import ReadOnlyNonces

_log = logging.getLogger("meshembed.win_launch_adapter")
SET_NAMES = ("llama-server.exe", "ggml-rpc-server.exe", "SYMLINKS.txt")      # the set's files (the MANIFEST names the same)
PACKED_SUFFIX = ".tar.gz"

_LOCK = threading.Lock()
_BUILT: Dict[str, Any] = {"done": False, "adapter": None}


@dataclass
class Runtime:
    api0: Any
    api_for: Callable[[Any], Any]
    sock_factory: Callable


def windows_runtime() -> Runtime:
    """The real Windows objects: WinApi for the calls before the start, WinApi on the server's output for the start, and the socket
    factory of the health probe. Only on Windows."""
    from meshembed_node import win_socket_factory as SF
    return Runtime(api0=WA.WinApi(), api_for=lambda write: WA.WinApi(write), sock_factory=SF.make_factory())


def switched_on(env: Dict[str, str]) -> bool:
    """The two switches: the per-OS gate (WIN-MAC-SERVE) and this machine's own (MESHEMBED_SERVE=1)."""
    return env.get("MESHEMBED_SERVE_WIN_MAC") == "1" and env.get("MESHEMBED_SERVE") == "1"


def packed_set_path() -> Path:
    """The packed set, beside this module, by the set's own sum in its name (auditor MAIN 21:14:35Z)."""
    return Path(__file__).resolve().parent / f"runtime-set-{ENV.SET_W_SUM}{PACKED_SUFFIX}"


def _spec_for_sha(sha: str):
    return next((s for s in llm.load_catalog(include_serve_only=True).values() if s.sha256 == sha), None)


def grant_new_folder(new: str, runtime: Runtime) -> None:
    """The rights on the NEW folder before the rename (the folder keeps the rights it was made with): owner, SYSTEM and the
    administrators, by number; read back. A folder that does not read back raises (the laying is refused, nothing moves)."""
    icacls = RIGHTS.icacls_path(WA.windows_dir())
    owner = runtime.api0.owner_user_sid()
    for sid_number in (owner, RIGHTS.SYSTEM_SID, RIGHTS.ADMIN_SID):
        for args in RIGHTS.sid_grant_args(icacls, sid_number, RIGHTS.owner_plan([new])):
            WA.run_icacls(args)
    sddl = runtime.api0.read_sddl(new)                    # each of the three read back as the container's own are: type, rights, flags
    for sid in (owner, RIGHTS.SYSTEM_SID, RIGHTS.ADMIN_SID):
        if not RIGHTS.read_back(sddl, sid, RIGHTS.MASK["F"], RIGHTS.OI_CI, owner):
            raise RIGHTS.RightsRefused(RIGHTS.WORD_SET, "a right of the owner, SYSTEM or the administrators is not as asked")


def build(node_id: str, *, env: Dict[str, str], sys_platform: str, owner_yes: Callable[[], Any],
          limits_source: Callable[[], Dict[str, Any]], clock: Callable[[], float], mono: Callable[[], float],
          local: Optional[str] = None, runtime: Optional[Runtime] = None) -> Optional[WindowsServeAdapter]:
    """The adapter, made now. None (and nothing made) unless Windows and both switches are on."""
    if sys_platform != "win32" or not switched_on(env):
        return None
    local = local if local is not None else WA.known_local_appdata()
    rt_ = runtime if runtime is not None else windows_runtime()
    paths = ENV.serve_paths(local)
    launcher = J.build_node_launcher(local, limits_source, clock, mono, api0=rt_.api0, api_for=rt_.api_for,
                                     sock_factory=rt_.sock_factory)
    state_folder = os.path.join(paths["base"], J.STATE_NAME)
    packed = packed_set_path()
    if not packed.is_file():
        _log.warning("the packed set is not in its place yet: the laying waits for it")
    factory = rt_.sock_factory
    socket_path = paths["socket"]
    return WindowsServeAdapter(
        launcher=launcher, node_id=node_id, owner_yes=owner_yes,
        rt=Path(paths["rt"]), names=SET_NAMES, manifest_name=ENV.SET_W_RT + ".sha256", expected_set_sum=ENV.SET_W_SUM,
        model_dir=Path(paths["m"]), spec_for_sha=_spec_for_sha, ensure=llm.ensure_model, cached=cache_file_light,
        nonces=ReadOnlyNonces(L.nonce_store_for(state_folder)),
        packed=lambda: packed if packed.is_file() else None,
        grant=lambda new: grant_new_folder(str(new), rt_),
        has_server=launcher.has_server, clock=mono,
        health_probe=lambda t: H.probe(socket_path, factory),
        connector=lambda t: CN.SocketHTTPConnection(socket_path, timeout=t, sock_factory=factory),
        is_link=rt_.api0.is_link)


def adapter_once(node_id: str, *, env: Dict[str, str], sys_platform: str, owner_yes: Callable[[], Any],
                 limits_source: Callable[[], Dict[str, Any]], clock: Callable[[], float], mono: Callable[[], float],
                 local: Optional[str] = None, runtime: Optional[Runtime] = None) -> Optional[WindowsServeAdapter]:
    """The one adapter of this process. Asked by the worker at each start: built on the first ask that is switched on, then given
    back as it is. A failure to build is logged by its kind and is not retried in this process."""
    if sys_platform != "win32" or not switched_on(env):
        return None                                        # nothing is built and nothing is remembered while the switch is off
    if SDY.daemon_is_admin(sys_platform):
        return None                                        # the administrator check comes before anything of ours is built (21:17:35Z, 4)
    with _LOCK:
        if _BUILT["done"]:
            return _BUILT["adapter"]
        try:
            adapter = build(node_id, env=env, sys_platform=sys_platform, owner_yes=owner_yes, limits_source=limits_source,
                            clock=clock, mono=mono, local=local, runtime=runtime)
        except Exception as ex:                            # the kind only; the duty stays off with its word
            _log.warning("the Windows adapter could not be built: %s", type(ex).__name__)
            adapter = None
        _BUILT.update(done=True, adapter=adapter)
        return adapter
