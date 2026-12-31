"""The figures and the command line of the Windows server (start_server's steps 5, 10, 11 of the half page rev 2, 0222e2b4cac9
and the addenda of 19:54:22Z). Pure: no Windows call, testable on any machine. The memory figures are the same in one place."""
import math
from typing import Dict, List, Optional

NEED_FACTOR = 1.25          # the working set: size_mb x 1.25 (auditor-3 19:54:22Z, 1); measured were 1,065 MB (Windows, 513 MB file) and 1,549 MB (Linux, 1,237 MB file)
REPACK_FACTOR = 1.4         # on top of the working set with --repack: (size x 1.25) x 1.4 (serve_ladder.py REPACK_FACTOR; auditor-3 20:45:32Z, 1)
SERVE_CTX_MAX = 8192        # the one pair the server gives out today (serve_warmset.py SERVE_CTX / SERVE_SLOTS); beyond it: plan_refused
SERVE_SLOTS_MAX = 2
NEED_PAD_MB = 512
REPACK_FROM_FREE_MB = 32768 # --repack from 32 GB free; below it --no-repack (serve-nodraft unit)
THREADS_MIN, THREADS_MAX = 1, 6
SHARE_MIN, SHARE_MAX = 1, 10000


def repack_for(free_mb: int) -> bool:
    """Decided once, from the same free memory as the limit: --repack from 32 GB free."""
    return free_mb >= REPACK_FROM_FREE_MB


class LaunchRefused(Exception):
    """A refusal of the start's figures, with its closed word (the worker reads .word, never the text)."""

    def __init__(self, word: str, detail: str = "") -> None:
        super().__init__(detail)
        self.word = word


def check_pair(ctx: int, slots: int) -> None:
    """The measured pair: beyond it nothing is made (auditor-3 20:45:32Z, 3; auditor MAIN 20:47:15Z, 2). Called first, at step 0."""
    if ctx > SERVE_CTX_MAX or slots > SERVE_SLOTS_MAX:
        raise LaunchRefused("plan_refused", "beyond the measured pair (8,192 context, 2 slots)")


def need_mb(size_mb: int, repack: bool) -> int:
    """What a model needs in memory, from the catalogue's size_mb alone (the server's ram_required_mb is not on the machine)."""
    factor = NEED_FACTOR * (REPACK_FACTOR if repack else 1.0)
    return int(math.ceil(size_mb * factor)) + NEED_PAD_MB


def memory_limit_mb(free_mb: int, total_mb: int, reserve_mb: int,
                    owner_cap_mb: Optional[int] = None) -> int:
    """One figure: the smallest of free minus the reserve, three quarters of all memory, and the owner's cap if set.
    The reserve is required (owner_memory.reserve_mb): nobody gets a silent default (auditor-3 20:44:08Z, 3)."""
    candidates = [free_mb - reserve_mb, (3 * total_mb) // 4]
    if owner_cap_mb is not None:
        candidates.append(owner_cap_mb)
    return max(0, min(candidates))


def fits(need: int, limit: int) -> bool:
    """A model that does not fit its limit is model_too_big: nothing is made."""
    return need <= limit


def threads_for(physical_cores: int) -> int:
    """Physical cores minus two, one to six (host_settings' rule)."""
    return max(THREADS_MIN, min(THREADS_MAX, physical_cores - 2))


def cores_ceiling(limits, logical: int) -> Optional[int]:
    """The owner's ceiling on cores, None = none. The agent's own rule (resources.cores_allowed: max_cpu_pct first, then
    max_cpu_cores), then the cores the owner reserves (reserve_cpu_cores) are taken off the machine before the threads are
    counted: the agent's busy guard keeps them idle, and here they are never ours (auditor-3 07:00:25Z)."""
    from meshembed_node.resources import cores_allowed
    try:
        reserve = int(float(limits.get("reserve_cpu_cores") or 0))
    except (TypeError, ValueError):
        reserve = 0
    usable = max(1, logical - reserve) if reserve > 0 else logical
    cap = cores_allowed(limits, logical)
    if usable < logical:
        cap = usable if cap is None else min(cap, usable)
    return cap


def threads_within(physical_cores: int, cores_cap: Optional[int]) -> int:
    """The chat's threads: threads_for, and never more than the owner's ceiling (the command line and the job share use this)."""
    t = threads_for(physical_cores)
    return t if cores_cap is None else max(THREADS_MIN, min(t, cores_cap))


def physical_or_half(physical: Optional[int], logical: int) -> int:
    """Unknown physical cores = half the logical ones (auditor-3 19:54:22Z, 7)."""
    return physical if physical else max(1, logical // 2)


def processor_share(threads: int, logical: int, owner_cap_rate: Optional[int] = None) -> int:
    """The job's processor share: threads / logical processors x 10,000, rounded, 1 to 10,000 (Windows counts it for the
    machine). owner_cap_rate is in TEN-THOUSANDTHS of the whole machine, as the share is; the console's per cent is turned
    into it by the caller (auditor-3 20:47:15Z, 3; auditor MAIN 20:47:15Z, 3)."""
    share = max(SHARE_MIN, min(SHARE_MAX, int(round(threads / max(1, logical) * 10000))))
    if owner_cap_rate is not None:
        share = min(share, owner_cap_rate)
    return max(SHARE_MIN, share)


def command_line(program: str, model: str, ctx: int, slots: int, threads: int, socket: str, free_mb: int) -> List[str]:
    """The arguments as a list, word by word, the same flags as the serve-nodraft unit (no draft model). The socket is a file
    named *.sock: llama-server takes --host as a socket only then, and any other text would be a network name (B1)."""
    check_pair(ctx, slots)                              # a second lock; the first is at step 0 of start_server
    if not socket.endswith(".sock"):
        raise LaunchRefused("server_not_started", "the socket is not a *.sock file: a fault of ours, not of the plan")
    repack = "--repack" if repack_for(free_mb) else "--no-repack"
    return [program, "--cache-ram", "0", "--ctx-checkpoints", "0", "--model", model, "-ngl", "0",
            "-t", str(threads), "-tb", str(threads), "-c", str(ctx), "--parallel", str(slots), repack,
            "--load-mode", "none", "--host", socket, "--no-webui", "--no-slots", "--no-ui-mcp-proxy"]


def processor_refusal(flags, machine=None) -> None:
    """start_server step 0: the processor's features are asked by cpu_guard (its Windows branch takes them from the flags it reads).
    Missing = cpu_unsupported; cannot tell = fine (auditor-3 19:54:22Z; the page, step 0)."""
    from meshembed_node import cpu_guard as CG
    missing = CG.missing_features(flags, machine)
    if missing:
        raise LaunchRefused("cpu_unsupported", "the processor lacks " + ",".join(missing))
