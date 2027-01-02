"""Entry point: meshembed-node <command> [options]

Commands:
  register  --backend URL --invite TOKEN [--node-id ID] [--json]
  run       (daemon loop)
"""
from __future__ import annotations

import argparse
from typing import Optional
import json
import re
import logging
import os
import sys
import uuid

from . import env_scrub as _env_scrub
_env_scrub.scrub()                                   # EV-2: before ANY module that may import llama_cpp is loaded
from . import pause as _pause                        # noqa: E402  logging/os/sys only
# P2-F4 (proof 2 on 160): worker (psutil, requests, the encoder's GPU probe) and Config are imported only AFTER the
# pause check, inside _start_daemon; at module load they kept a paused task "Running" for ~30 s before it refused.


def _save_credentials(backend: str, node_id: str, api_key: str, old_text=None) -> bool:
    """Write the three lines of a registration into ~/.meshembed/.env and keep every other line (REGISTER-DROPS-SETTINGS).
    `old_text` is what the file held BEFORE the server was asked (read_before). Returns True when the file is written.
    When the write fails AFTER the server has answered (the old key is already withdrawn), the merged settings stay in
    .env.new (same rights) and one plain sentence says so; nothing is written over the old file (auditor MAIN 11:25:40Z)."""
    import pathlib
    from .env_merge import merge_env, read_before, write_atomic
    env_file = pathlib.Path.home() / ".meshembed" / ".env"
    fallback = env_file.with_name(".env.new")
    updates = {"MESHEMBED_BACKEND": backend, "MESHEMBED_NODE_API_KEY": api_key, "MESHEMBED_NODE_ID": node_id}
    if old_text is None:
        old_text = read_before(env_file)
    if old_text is None:
        merged = merge_env("", updates)
        reason = "the file could not be read"
    else:
        merged = merge_env(old_text, updates)
        reason = None
    if reason is None:
        try:
            write_atomic(env_file, merged)
            return True
        except Exception as exc:  # noqa: BLE001 - the key must not be lost to a traceback
            reason = f"the file could not be written ({type(exc).__name__})"
    try:
        write_atomic(fallback, merged)
        print(f"Error: {reason}. The new settings are in {fallback} (same rights). Once the program that holds "
              f"{env_file.name} is closed, put that file in place of {env_file.name}.", file=sys.stderr)
    except Exception as exc:  # noqa: BLE001
        print(f"Error: {reason}, and {fallback} could not be written either ({type(exc).__name__}). "
              f"The server has issued a new key for this machine; run register again with a new invite.", file=sys.stderr)
    return False


_INVITE_TOKEN_RE = __import__("re").compile(r"^[a-f0-9]{64}$")


def _enrolled_here(backend: str) -> Optional[str]:
    """The node id in ~/.meshembed/.env when it holds credentials for `backend`, else None."""
    from pathlib import Path
    env = Path.home() / ".meshembed" / ".env"
    try:
        vals = dict(l.split("=", 1) for l in env.read_text(encoding="utf-8-sig").splitlines() if "=" in l)
    except OSError:
        return None
    if vals.get("MESHEMBED_NODE_API_KEY") and vals.get("MESHEMBED_NODE_ID") \
            and vals.get("MESHEMBED_BACKEND", "").rstrip("/") == backend.rstrip("/"):
        return vals["MESHEMBED_NODE_ID"].strip()
    return None


INVITE_ENV = "MESHEMBED_REGISTER_INVITE"


def _cmd_register(args: argparse.Namespace) -> None:
    """Consume an invite token and register this node. Prints the API key."""
    import requests

    backend = args.backend.rstrip("/")
    node_id = args.node_id or uuid.uuid4().hex

    # Client-side format pre-check — fast feedback on typos, and matches
    # what the backend will accept anyway (anti-DDoS layer 1). Format:
    # 64 lowercase hex chars (server uses `secrets.token_hex(32)`).
    token = (args.invite if args.invite is not None else os.environ.pop(INVITE_ENV, "")).strip()
    if not _INVITE_TOKEN_RE.match(token):
        print(
            "Error: invite token format invalid — expected 64 hex characters\n"
            "       (lowercase a-f and 0-9, no spaces, no quotes).\n"
            f"       Got a token of length {len(token)} (the token itself is not printed).",
            file=sys.stderr,
        )
        sys.exit(2)
    args.invite = token

    # Phase 5 hardening — Sybil defense. `collect_fingerprint()` returns
    # (fp, gpu_uuid, is_vm) as of 2026-05-22; the previous 2-target unpack
    # silently failed with ValueError and shipped `machine_fingerprint=None`,
    # which broke duplicate-laptop detection on the backend.
    from . import __version__ as _agent_version
    from .fingerprint import collect_fingerprint
    try:
        fp, gpu_uuid, is_vm = collect_fingerprint()
    except Exception as exc:
        print(f"Warning: failed to compute hardware fingerprint: {exc}", file=sys.stderr)
        fp, gpu_uuid, is_vm = None, None, False

    # Machine resources, measured HERE at enrolment (2026-08-08).
    #
    # gpu_model was hardcoded "unknown" and no memory figures were sent at all,
    # so a freshly onboarded node showed "unknown / 0 MB / 0 MB" in the dashboard
    # until its first /get_job poll happened to fill them in. The installer has
    # ALREADY detected the GPU by this point -- it prints "NVIDIA GPU detected:
    # ..." a few lines earlier -- the value simply never reached the backend, so
    # the operator could not judge a box at the moment they onboarded it.
    #
    # Every probe is best-effort: a machine that cannot report its resources must
    # still be able to enrol. Failing registration over a metrics read would be a
    # far worse outcome than a node that reports zero.
    gpu_model, vram_free_mb, ram_free_mb = "unknown", None, None
    try:
        from .worker import GPU_MODEL as _gpu, vram_free_mb as _vram
        gpu_model = _gpu or "unknown"
        vram_free_mb = _vram()
    except Exception as exc:
        print(f"Warning: could not read GPU info: {exc}", file=sys.stderr)
    try:
        import psutil as _ps
        ram_free_mb = int(_ps.virtual_memory().available / 1024 / 1024)
    except Exception as exc:
        print(f"Warning: could not read RAM info: {exc}", file=sys.stderr)

    payload = {
        "invite_token": args.invite,
        "node_id":      node_id,
        "gpu_model":    gpu_model,
        "agent_version": _agent_version,
        "machine_fingerprint": fp,
        "gpu_uuid": gpu_uuid,
        "is_vm":        is_vm,
        "force":        bool(getattr(args, "force", False)),
        # fresh=True discards an existing node on this hardware and enrols a new
        # one (reputation from zero). Default False = RE-ESTABLISH: keep the
        # node's identity and earned history, rotate only the credentials.
        "fresh":        bool(getattr(args, "fresh", False)),
        "vram_free_mb": vram_free_mb,
        "ram_free_mb":  ram_free_mb,
    }
    # REGISTER-DROPS-SETTINGS (auditor MAIN 10:20:28Z): the settings file is read BEFORE the server is asked. A file that
    # is there but cannot be read now stops the registration here: nothing is sent, the invite stays good.
    import pathlib as _pl
    from .env_merge import read_before
    no_save = bool(getattr(args, "no_save", False))
    old_settings = "" if no_save else read_before(_pl.Path.home() / ".meshembed" / ".env")
    if not no_save and old_settings is None:
        print("Error: ~/.meshembed/.env is there but cannot be read now; nothing was sent to the server. "
              "Close the program that holds it, then run register again with the same invite.", file=sys.stderr)
        sys.exit(1)
    try:
        resp = requests.post(f"{backend}/nodes/register", json=payload, timeout=15, allow_redirects=False)
        if 300 <= resp.status_code < 400:
            print("Error: the registration was answered with a redirect to another address; nothing was sent on. "
                  "If nothing was registered, the invitation is still good.", file=sys.stderr)
            sys.exit(1)
        resp.raise_for_status()
    except requests.HTTPError as exc:
        detail = ""
        try:
            detail = exc.response.json().get("detail", "")
        except Exception:
            pass
        # INSTALL-LOG-KEY / auditor MAIN 10:20:28Z: a detail is printed only as a plain word (a list may quote what was sent)
        plain = detail if isinstance(detail, str) and re.fullmatch(r"[a-z_]{1,60}", detail) else None
        # The same invite run a second time (finding F2, 2026-10-15: "409 invite_token_already_used"
        # although the first run HAD enrolled this machine). When this machine already holds
        # credentials for this backend, say so -- that is success, not an error.
        if getattr(exc.response, "status_code", None) == 409 and "invite_token_already_used" in str(detail):
            enrolled = _enrolled_here(backend)
            if enrolled:
                if args.json:
                    # developer2 2026-12-31 (auditor MAIN 19:40:48Z point 4): a success for the installer, as JSON, no key;
                    # the credentials already on disk stand
                    from .stdout_guard import emit_json_line
                    emit_json_line({"already_enrolled": True, "node_id": enrolled})
                    sys.exit(0)
                print(f"This invite was already used, and this machine is already enrolled with {backend} "
                      f"as node {enrolled} (credentials in ~/.meshembed/.env). Nothing to do.")
                sys.exit(0)
        code = getattr(exc.response, "status_code", "?")
        print(f"Error: the server refused the request ({code})" + (f": {plain}" if plain else "."), file=sys.stderr)
        sys.exit(1)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)

    try:
        data = resp.json()
    except ValueError:
        print("Error: the registration answer was not JSON (the answer is not printed). Nothing was registered by this computer "
              "from that answer. If nothing was registered, the invitation is still good.", file=sys.stderr)
        sys.exit(1)
    # The backend may have RE-ESTABLISHED an existing node rather than creating
    # one, in which case its node_id is authoritative and differs from the uuid
    # we generated. Echoing our own would write the wrong id into .env.
    node_id = data.get("node_id") or node_id
    data["node_id"] = node_id
    if args.json:
        # Machine output: the installers capture it into a variable and write the .env
        # themselves; never echoed to a console by them.
        from .stdout_guard import emit_json_line   # developer2 2026-12-31: the answer alone on standard output
        emit_json_line(data)
    else:
        # The API key is a credential: never on the console when it is being saved (finding
        # F4, 2026-10-15: a console with "api_key: msh_node_..." was pasted into chat).
        print(f"Node registered:")
        print(f"  node_id:     {data['node_id']}")
        print(f"  node_number: N-{data['node_number']:04d}")
        if getattr(args, "no_save", False):
            print(f"  api_key:     {data['api_key']}")
            print("  (--no-save: this is the ONLY copy of the key -- store it now; it is not shown again)")
        print()

    # Save credentials to ~/.meshembed/.env unless --no-save was passed.
    if not getattr(args, "no_save", False):
        if not _save_credentials(args.backend, data["node_id"], data["api_key"], old_text=old_settings):
            sys.exit(1)
        if not args.json:
            import pathlib
            env_path = pathlib.Path.home() / ".meshembed" / ".env"
            print(f"Credentials saved to {env_path}")
            print("Start the daemon with: meshembed-node run")


def _setup_logging() -> None:
    """Log to stdout AND ~/.meshembed/node.log on every platform.

    The mac LaunchAgent redirects stdout to node.log, but the Windows scheduled
    task and the systemd unit may not — so a daemon that crashed on startup left
    no trace on those platforms (this is what made the 2026-06 'node shows
    offline but the box is up' issue undiagnosable). A self-managed FileHandler
    guarantees node.log exists wherever the daemon runs. Best-effort: never block
    startup if the log file can't be opened."""
    import pathlib

    # pythonw.exe (the Windows task since v0.3.73: no console window to close)
    # has no stdout; node.log below is then the only log, which is the point.
    handlers: list[logging.Handler] = (
        [logging.StreamHandler(sys.stdout)] if sys.stdout is not None else [])
    try:
        log_dir = pathlib.Path.home() / ".meshembed"
        log_dir.mkdir(parents=True, exist_ok=True)
        handlers.append(logging.FileHandler(log_dir / "node.log", encoding="utf-8"))
    except Exception as exc:  # pragma: no cover — never block on logging
        print(f"Warning: could not open node.log: {exc}", file=sys.stderr)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s — %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
        handlers=handlers,
    )


def _start_daemon() -> None:
    """The pause check comes FIRST (P2-F4): before worker, Config, requests or the encoder are imported, so a paused
    node exits within a second and makes no network call. run() checks again ("start") and before every poll."""
    _pause.enforce("start")

    def _in_process() -> int:
        from .config import Config
        from .worker import exit_after_drain, run
        run(Config())
        exit_after_drain()
        return 0

    # WIN-OTA-HELPER-SELF-KILL C1: the old daemon has exited, so pip's stash of the old llama_cpp is unlocked. This runs
    # before the worker (and so llama_cpp) is imported. Windows only: the stash exists because Windows locks the DLLs of a
    # running daemon. On Linux/macOS pip keeps its "~" stash as its rollback copy during an install, so a sweep there
    # could break a failed install. On Windows the parent sweeps before the restricted relaunch; the child sweeps again
    # (idempotent), and a child without the rights only logs a warning.
    if os.name == "nt":
        from .runtime_stash import sweep_runtime_stash
        sweep_runtime_stash()

    # W4 (0.3.87): on Windows, when this process's own token holds Administrators ENABLED (or High integrity), relaunch as a child under a restricted
    # copy of that token and supervise it (docs/DESIGN_W4_RESTRICTED_TOKEN_RELAUNCH). Every other case returns None and runs in-process as before.
    from . import restricted_relaunch as _relaunch
    rc = _relaunch.maybe_relaunch(sys.argv, _in_process, paused=_pause.paused)
    if rc is not None:
        sys.exit(rc)
    _in_process()


def _cmd_run(args: argparse.Namespace) -> None:
    _setup_logging()
    _pause.enforce("start")                          # before the setup flow too: a paused node never asks for an invite

    # If credentials are missing, run the browser-based setup flow
    # first. The setup server blocks until the operator submits a
    # valid invite token, then we proceed into the normal poll loop
    # with the freshly-written credentials.
    if not _credentials_present():
        _run_setup_flow(args)

    _start_daemon()


def _credentials_present() -> bool:
    """Check if the daemon already has an API key + node id either in
    the environment or in `~/.meshembed/.env`. Mirrors what Config()
    reads — if it'd raise on missing required vars, we treat it as
    'needs setup'.
    """
    import os, pathlib
    if os.environ.get("MESHEMBED_NODE_API_KEY") and os.environ.get("MESHEMBED_NODE_ID"):
        return True
    env_file = pathlib.Path.home() / ".meshembed" / ".env"
    if not env_file.exists():
        return False
    try:
        content = env_file.read_text(encoding="utf-8-sig", errors="replace")   # RC-d: as Config reads it
    except Exception:
        return False
    return ("MESHEMBED_NODE_API_KEY=" in content
            and "MESHEMBED_NODE_ID=" in content)


def _run_setup_flow(args: argparse.Namespace) -> None:
    """Block the daemon until first-time setup completes. Starts the
    local-browser setup server at 127.0.0.1:7842, opens the system
    browser, waits for the operator to submit a valid invite token,
    then returns.
    """
    import os, threading, time
    from . import __version__ as _agent_version
    from .setup_server import start_setup_server
    from .fingerprint import collect_fingerprint

    backend = os.environ.get(
        "MESHEMBED_BACKEND", "https://meshembed.clusterhive.io"
    ).rstrip("/")

    try:
        fp, gpu_uuid, _is_vm = collect_fingerprint()
    except Exception:
        fp, gpu_uuid, _is_vm = None, None, False

    # Best-effort GPU model name for the setup page.
    gpu_model = "unknown"
    try:
        from .worker import GPU_MODEL  # type: ignore[attr-defined]
        gpu_model = GPU_MODEL or "unknown"
    except Exception:
        pass

    done = threading.Event()

    def _on_success() -> None:
        # Tiny grace period so the HTTP 200 reaches the browser before
        # we tear the server down.
        time.sleep(1.0)
        done.set()

    server, _evt = start_setup_server(
        backend_url=backend,
        gpu_model=gpu_model,
        machine_fingerprint=fp,
        gpu_uuid=gpu_uuid,
        agent_version=_agent_version,
        on_success=_on_success,
        open_browser=True,
    )

    try:
        done.wait()
    except KeyboardInterrupt:
        print("\nSetup cancelled by user.", file=sys.stderr)
        server.shutdown()
        sys.exit(130)

    server.shutdown()
    server.server_close()
    print("Setup complete. Starting daemon…", flush=True)


def main() -> None:
    _env_scrub.scrub()                               # EV-2 again (a caller may have imported this module earlier)
    parser = argparse.ArgumentParser(
        prog="meshembed-node",
        description="MeshEmbed Node daemon",
    )
    sub = parser.add_subparsers(dest="command")

    # register
    p_reg = sub.add_parser("register", help="Register this node with an invite token")
    p_reg.add_argument("--backend", required=True, help="Backend URL, e.g. https://meshembed.clusterhive.io")
    # INS-1 (auditor 2026-11-02 08:20:10Z): the installers pass the token in MESHEMBED_REGISTER_INVITE, not on argv,
    # where every local user could read it (ps, /proc/<pid>/cmdline) while the registration runs. --invite is kept for
    # people running the command by hand.
    p_reg.add_argument("--invite",  default=None, help="Single-use invite token (else $MESHEMBED_REGISTER_INVITE)")
    p_reg.add_argument("--node-id", dest="node_id", default=None, help="Node UUID (auto-generated when omitted)")
    p_reg.add_argument("--json", action="store_true", help="JSON output (for scripts)")
    p_reg.add_argument("--no-save", dest="no_save", action="store_true", help="Do not save credentials to ~/.meshembed/.env")
    p_reg.add_argument("--force", action="store_true", help="Allow registering a second node on hardware already registered by this operator")
    p_reg.add_argument(
        "--fresh",
        action="store_true",
        help=(
            "Discard this hardware's existing node and enrol a NEW one "
            "(reputation starts from zero). Default is to re-establish: keep "
            "the node's identity and earned history, rotate credentials only."
        ),
    )

    # run
    p_run = sub.add_parser("run", help="Start the daemon (uses environment variables)")
    # W4: set only by the Windows parent on the restricted child it starts (never by a person); --admin-relaunch carries the closed report value
    p_run.add_argument("--restricted-child", dest="restricted_child", action="store_true", help=argparse.SUPPRESS)
    p_run.add_argument("--admin-relaunch", dest="admin_relaunch", default=None, help=argparse.SUPPRESS)

    # maintenance (docs/DESIGN_NODE_MAINTENANCE_2026-10-14.md)
    p_mt = sub.add_parser("maintenance", help="Inspect / repair this installation without calling pip or uv by hand")
    p_mt.add_argument("action", choices=["status", "llm-disable", "llm-enable", "repair-venv"])
    p_mt.add_argument("--json", action="store_true", help="status as JSON")
    # remove-serve (developer2, 2026-12-30): the serve side of the Windows chat; the plan by default, --yes removes
    p_rs = sub.add_parser("remove-serve", help="Remove the serve side of the Windows chat (the plan by default; --yes removes)")
    p_rs.add_argument("--yes", action="store_true", help="remove (without it: the plan and the looks only)")
    p_rs.add_argument("--look", action="store_true", help="print the agent's, the server's and the profile's state; changes nothing")

    # selfcheck (v0.3.80 D-4): the installers' import-and-start-guard check of the installed package
    sub.add_parser("selfcheck", help="Check that this installation can start (imports + start guards; no network)")

    args = parser.parse_args()

    if args.command == "selfcheck":
        from .selfcheck import main as _selfcheck
        sys.exit(_selfcheck())

    if args.command == "maintenance":
        from .maintenance import main as _maintenance
        sys.exit(_maintenance(args.action, as_json=args.json))

    if args.command == "remove-serve":
        from .win_serve_remove_cli import main as _remove_serve
        sys.exit(_remove_serve((["--look"] if args.look else []) + (["--yes"] if args.yes else [])))

    if args.command == "register":
        from .stdout_guard import json_stdout_guard
        if getattr(args, 'json', False):
            with json_stdout_guard():
                _cmd_register(args)
        else:
            _cmd_register(args)
    elif args.command == "run":
        _cmd_run(args)
    else:
        # Backwards compatibility: no subcommand → run directly. (The service
        # registrations now pass 'run' explicitly, but a bare invocation must
        # still start the daemon, not error out. Windows tasks registered before
        # v0.3.73 run exactly this form: "-m meshembed_node".)
        _setup_logging()
        _start_daemon()


if __name__ == "__main__":
    main()
