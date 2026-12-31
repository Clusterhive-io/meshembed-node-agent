"""Batch LLM generation on an operator node, via llama.cpp / GGUF.

docs/LLM_INFERENCE_DESIGN.md par.3. The runtime choice is not a preference, it
falls out of MODEL_ONBOARDING_POLICY.md:

- **No torch.** llama.cpp sidesteps the whole torch ABI surface, which is the
  thing that has broken this fleet before (a node that installs torchvision
  reports zero models). It also runs on CPU-only machines, which par.11 argues
  is the capacity that actually exists in an office.
- **No third-party code executes.** GGUF is a static weights format: nothing
  runs author code at load time, so the `trust_remote_code` gate that keeps
  jina and nomic out of the embedding catalog does not even arise here.

Two more rules this module keeps:

- **Every artifact is pinned by SHA-256**, verified after download AND before
  load. A node that cannot verify a file does not serve that model; it does not
  fall back. The pin is what makes the SOURCE safe rather than something the
  source has to be trusted for: if bytes change upstream, verification fails and
  the node refuses to serve. `MESHEMBED_GGUF_MIRROR` therefore takes any HTTPS
  prefix; our own mirror is worth having for availability and bandwidth at fleet
  scale, not for integrity.
- **A model is advertised only if this machine can actually run it.** The
  backend routes on `installed_models`, so advertising a 7B on a 4 GB box
  would take work the node then fails. Capability is measured, not declared.

There is deliberately no fallback path. `encoder.encode` degrades to a
hash-embed when a model will not load, because a wrong vector is detectable
downstream by its sha. A wrong completion is not detectable at all, so a node
that cannot generate correctly must fail the subjob and say so.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import re
import logging
import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import model_blocks, read_cap

log = logging.getLogger(__name__)

# Where verified GGUF artifacts live on the node.
CACHE_DIR = Path(
    os.environ.get("MESHEMBED_GGUF_DIR", str(Path.home() / ".meshembed" / "gguf"))
)
# Where artifacts are fetched from. Any HTTPS prefix; the SHA-256 pin is what
# makes the source safe, so this may point at our own mirror or at an upstream
# repository. Unset means the node never downloads weights at all.
MIRROR = os.environ.get("MESHEMBED_GGUF_MIRROR", "").rstrip("/")

# The most recent weight fetch that failed, as {model_id, error, at}. Cleared
# when that model is fetched successfully. Reported in readiness(): a failed
# download used to leave the node answering `warming` for ever with the reason
# only in its own journal, indistinguishable from a slow one.
_LAST_FETCH_ERROR: "Optional[Dict[str, Any]]" = None

# The owner's ticks (pinned_models) as the last get_job REPLY carried them; None means no
# restriction. Read by readiness() so a node that is simply not PERMITTED to
# fetch a model says so, instead of `warming` (2026-09-24: node 739677 sat on
# `warming` for an hour because its pinned set was embedding-only), and by
# servable_models(), so a model outside the ticks is never ADVERTISED (BP-N1 below).
_PINNED: "Optional[set]" = None

# BP-N1 (UNTICK-RUN, auditor MEDIUM-HIGH 2026-11-09T10:25:37Z, DESIGN GO): True from the daemon's start until the
# first get_job reply has told it the owner's ticks. While True NO generation model is advertised, so /register and
# the first /get_job cannot offer a model the owner never ticked. Off by default: only the daemon sets it.
_PINS_PENDING: bool = False


def set_pinned(pinned: Optional[List[str]]) -> None:
    """Record the owner's ticks from a get_job reply (BP-N1). The meaning of the list, the SAME on the backend
    (eligibility.generation_ticked, BB-1): a NON-EMPTY list is an allow-list over all ids (embedding and generation
    together); an empty list or None is NO allow-list. Clears the start-up pending state."""
    global _PINNED, _PINS_PENDING
    ids = [m for m in (pinned or []) if m]
    new = set(ids) if ids else None
    if new != _PINNED:
        _FETCH_FAILS.clear()                       # WF-C3: a tick change resets the fetch backoff
    _PINNED = new
    _PINS_PENDING = False


def mark_pins_pending() -> None:
    """The daemon's start, before /register: advertise no generation model until the ticks are known (BP-N1)."""
    global _PINS_PENDING
    _PINS_PENDING = True


def pin_allows(model_id: str) -> bool:
    """True when the owner's ticks permit this generation model: the ticks are known AND (no allow-list, or the
    model is in it)."""
    return not _PINS_PENDING and (_PINNED is None or model_id in _PINNED)


def _record_fetch_error(spec, error: str) -> None:
    global _LAST_FETCH_ERROR
    _LAST_FETCH_ERROR = {"model_id": spec.model_id, "error": str(error)[:300],
                         "at": int(time.time())}


_METERED_SAID: Dict[str, bool] = {}
_METERED_UNTIL: Dict[str, float] = {}
METERED_TRY_EVERY_S = 60.0


def clear_last_fetch_error(model_id: Optional[str] = None) -> None:
    """A new stage takes back the last refusal's word of THE MODEL BEING STAGED (auditor-3 01:23:21Z, 2; 01:52:00Z): a record of another
    model (a batch model whose download really failed) is not touched."""
    global _LAST_FETCH_ERROR
    if model_id is None or (_LAST_FETCH_ERROR and _LAST_FETCH_ERROR.get("model_id") == model_id):
        _LAST_FETCH_ERROR = None


def last_fetch_error() -> Optional[Dict[str, Any]]:
    """The last fetch refusal of the model code, as its word (model_id, error, at), or None."""
    return dict(_LAST_FETCH_ERROR) if _LAST_FETCH_ERROR else None


def _source_url(spec) -> Optional[str]:
    """Where to fetch this model from: the mirror when set, else upstream."""
    if MIRROR:
        return f"{MIRROR}/{spec.file}"
    return spec.url or None

_LIMITS: Dict[str, Any] = {}

# The model currently resident in this process, and its weight size. RAM it
# occupies is RECLAIMABLE -- unloading it frees it -- so the fit rule must
# add it back, or loading a model un-advertises that very model (measured
# 2026-09-18: the 3B needs 4 GB available, held 2 GB itself, the node
# reported 3.3 GB available and stopped advertising it; 59 items sat queued
# while the node idled). A loaded model is always servable: it is running.
_LOADED: Optional[Tuple[str, float]] = None      # (model_id, size_gb)


def _loaded_gb() -> float:
    return float(_LOADED[1]) if _LOADED else 0.0


def _loaded_id() -> Optional[str]:
    return _LOADED[0] if _LOADED else None


def idle_ttl_s() -> float:
    """Seconds an unused generation model stays resident (MESHEMBED_LLM_IDLE_TTL_S,
    default 300; 0 or negative keeps it resident, the behaviour before v0.3.72)."""
    try:
        return float(os.environ.get("MESHEMBED_LLM_IDLE_TTL_S", "300") or 0)
    except ValueError:
        return 300.0


def ram_reserve_gb() -> float:
    """Memory the operator keeps for the host, never offered to generation.

    MESHEMBED_RAM_RESERVE_MB (default 1024; a hub or a workstation sets more).
    2048 refused the 8 GB sandbox node the 3B it had served all day (2026-09-27).
    Reported on every poll, so the backend applies the same test before it
    offers an item (docs/DESIGN_CAPACITY_AWARE_SCHEDULING.md).
    """
    try:
        return max(0.0, float(os.environ.get("MESHEMBED_RAM_RESERVE_MB", "1024") or 0)) / 1024.0
    except ValueError:
        return 1.0


def _total_ram_gb() -> float:
    try:
        import psutil
        return psutil.virtual_memory().total / (1024 ** 3)
    except Exception:
        return 0.0


# OWNER-MEM (auditor-3 20:36:29Z): while the owner's act lasts, no batch model that is not resident is loaded and none is
# offered; the resident one keeps serving the piece in hand. The worker sets the gate (owner_memory_duty.room_allowed).
_OWNER_ROOM = lambda: True


def set_owner_room_gate(fn) -> None:
    global _OWNER_ROOM
    _OWNER_ROOM = fn if fn is not None else (lambda: True)


def fits_now(spec: "ModelSpec") -> bool:
    """Fresh check before LOADING: the model is resident, or available memory
    (plus what the resident model would give back) minus the reserve covers it.
    False means decline the item rather than load into a thrashing host: node
    23711, 2026-09-27, sat in D state loading the 3B with ~230 MB available.
    While the owner's act lasts, a model that is not resident is not loaded (OWNER-MEM)."""
    if spec.model_id == _loaded_id():
        return True
    if not _OWNER_ROOM():
        return False
    return _usable_ram_gb() + _loaded_gb() - ram_reserve_gb() >= spec.min_ram_gb


def set_limits(limits: Optional[Dict[str, Any]]) -> None:
    """The operator's resource_limits, as last seen on the poll (worker sets it)."""
    global _LIMITS
    _LIMITS = dict(limits or {})


def _current_limits() -> Dict[str, Any]:
    return _LIMITS


# Shipped beside this module; a signed data file, so adding a model to the
# fleet is a catalog change and a release, not a code change.
CATALOG_PATH = Path(__file__).with_name("llm_catalog.json")

_DOWNLOAD_CHUNK = 1 << 20
_FETCH_BACKOFF_S = (0, 10, 60)   # seconds to wait before each of three attempts


@dataclass(frozen=True)
class ModelSpec:
    model_id: str          # what the backend routes on
    file: str              # artifact name on the mirror
    sha256: str            # pinned; verified on download and on load
    size_mb: int
    min_ram_gb: float      # to LOAD and generate at a usable rate
    context: int           # n_ctx to open
    note: str = ""
    # Where the weights live upstream. Used when no mirror is configured. The
    # sha256 above makes any source safe -- a wrong byte fails verification --
    # so this is a question of reach, not trust (docs/MODEL_MIRROR.md). Each
    # model carries its own URL because the catalogue's files live in
    # different upstream repositories, which a single mirror prefix cannot
    # express.
    url: str = ""
    # Arguments for the model's OWN chat template (the GGUF's tokenizer.chat_template),
    # e.g. {"enable_thinking": false} for Qwen3.x. Set only in this signed catalogue,
    # never by the backend or a job. When present, the node renders the template
    # itself in a sandboxed Jinja environment and completes the rendered prompt:
    # llama-cpp-python's default chat handler cannot pass template arguments, and
    # for a thinking model that decided 3/20 against 19/20 (docs/DESIGN_A3). When
    # absent, generation is exactly as before (create_chat_completion).
    chat_template_kwargs: Optional[dict] = None
    # F-1 (auditor 2026-10-28 12:28Z): a model served ONLY through a signed serve plan (serve_duty). load_catalog()
    # leaves it out by default, so it is never pre-warmed, never advertised, never loaded for a job; only
    # load_catalog(include_serve_only=True) -- the serve duty -- sees it, and fetches it for a verified plan only.
    serve_only: bool = False
    # DISK-AWARE NODE item (1): a block manifest for this file (name in llm_blocks/) and its sha256. Both set = the file
    # is verified block by block against a manifest that is itself pinned by this signed catalogue (model_blocks.py);
    # both empty = the whole-file path, exactly as before. One set without the other, or a manifest that does not verify,
    # means the model is NOT served (fail closed).
    blocks_manifest: str = ""
    blocks_manifest_sha256: str = ""


@dataclass
class Generation:
    text: str
    input_tokens: int
    output_tokens: int
    seconds: float
    model_sha: str
    # Geometric-mean token probability of the completion, 0..1, or None when
    # the runtime returned no logprobs. The cascade's escalation signal: a
    # constrained answer the model was unsure of is exactly the item worth
    # sending to a bigger model.
    confidence: Optional[float] = None
    # Seconds of this item spent loading the model (0.0 when it was resident).
    # Reported as load_ms: a subjob whose wall time is nearly all load is a
    # thrashing node, not slow compute (N-23711, 2026-10-11).
    load_seconds: float = 0.0
    # Threads this item ran with when load-adaptive threads chose them (None = the load-time setting).
    threads: Optional[int] = None


def load_catalog(path: Path = CATALOG_PATH, *, include_serve_only: bool = False) -> Dict[str, ModelSpec]:
    """Read the fleet catalog. A missing or broken catalog means no LLM work.

    Never raises: a node whose catalog is unreadable must keep serving
    embeddings rather than crash-looping. It simply advertises no LLM models,
    which the backend reads as "do not route generation here".
    """
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        specs = [ModelSpec(**e) for e in raw.get("models", [])]
        return {s.model_id: s for s in specs if include_serve_only or not s.serve_only}
    except Exception as exc:                       # pragma: no cover - defensive
        log.warning("llm: catalog unreadable (%s); no LLM models advertised", exc)
        return {}


def _usable_ram_gb() -> float:
    """RAM we may actually count on, not RAM installed.

    Uses available rather than total: a workstation with 16 GB where the owner
    has 13 GB in use cannot run a 7B model, and finding that out by being
    assigned one is the failure mode this avoids.

    Since v0.3.72 also capped by this process's cgroup budget (memory.high /
    memory.max): N-23711's host had room for a 7B, its 6 GB unit did not.
    """
    try:
        from .membudget import available_mb
        return available_mb() / 1024.0
    except Exception:
        return 0.0


def runtime_available() -> bool:
    """Installed AND safe to import on this machine.

    The import itself can kill the process (SIGILL on a CPU without the
    instructions the wheel uses: the Z400, 10-12..10-14), so it is never tried
    in-process before cpu_guard has said yes, nor in safe mode
    (docs/DESIGN_CPU_FEATURE_GUARD_2026-10-14.md).
    """
    from . import cpu_guard, safe_mode
    if safe_mode.active() or not cpu_guard.runtime_installed():
        return False
    if not cpu_guard.verdict()["ok"]:
        return False
    try:
        import llama_cpp  # noqa: F401
        return True
    except Exception:
        return False


_EXEC_CLASS: Optional[Dict[str, Any]] = None


def execution_class() -> Dict[str, Any]:
    """What produced this node's output, beyond the model weights.

    docs/LLM_DETERMINISM.md. Identical weights and greedy decoding do not by
    themselves guarantee two nodes agree: llama.cpp dispatches different SIMD
    kernels per CPU, and a GPU is a different kernel set entirely. Thread count
    and runtime version were measured and did NOT diverge; CPU microarchitecture
    is untested and is the plausible one.

    So the node reports the class rather than the platform guessing at it. This
    is deliberately only VISIBILITY: nothing routes on it yet, because we do not
    have field measurements to route on. It is what makes those measurements
    interpretable -- without it a real divergence and a heterogeneous fleet look
    identical, and a canary reference cannot be scoped to the class that
    produced it.

    `simd` comes from llama.cpp's own report of the kernels it CHOSE, not from
    /proc/cpuinfo: what the CPU supports and what the build uses are different
    questions, and only the second affects the arithmetic.

    Cached: the answer cannot change without a restart.
    """
    global _EXEC_CLASS
    if _EXEC_CLASS is not None:
        return _EXEC_CLASS
    import platform
    # The OS stands for the COMPILER of the wheel (gcc on Linux, MSVC on
    # Windows, clang on macOS): same version and same SIMD set can still round
    # differently. Added 2026-09-26 after a Linux/Intel and a Windows/AMD node
    # returned different output for 3 of 6 swapped items while each reproduced
    # itself exactly (docs/MEASUREMENT_RELIABILITY_ACCEPTANCE_2026-09-26.md).
    info: Dict[str, Any] = {"runtime": None, "gpu_offload": None, "simd": None,
                            "os": f"{platform.system()}-{platform.machine()}".lower()}
    if not runtime_available():
        return info                      # absent, or unsafe to import here
    try:
        import llama_cpp
        info["runtime"] = f"llama-cpp-python/{llama_cpp.__version__}"
        try:
            info["gpu_offload"] = bool(llama_cpp.llama_supports_gpu_offload())
        except Exception:
            pass
        try:
            raw = llama_cpp.llama_print_system_info()
            text = raw.decode() if isinstance(raw, bytes) else str(raw)
            # "AVX2 = 1 | FMA = 0 | ..." -> the enabled names, sorted so the
            # class id is stable across builds that reorder the report.
            enabled = sorted(
                part.split("=")[0].strip()
                for part in text.replace("CPU :", "").split("|")
                if "=" in part and part.split("=")[1].strip() == "1"
            )
            info["simd"] = ",".join(enabled) or None
        except Exception:
            pass
    except Exception:
        return info                      # no runtime: every field stays None
    # A short stable handle for grouping. Routing, when it exists, groups on
    # this rather than comparing three fields.
    info["class_id"] = hashlib.sha256(
        f"{info['runtime']}|{info['gpu_offload']}|{info['simd']}|{info['os']}".encode()
    ).hexdigest()[:12]
    _EXEC_CLASS = info
    return info


def servable_models(
    catalog: Optional[Dict[str, ModelSpec]] = None,
    ram_gb: Optional[float] = None,
) -> List[ModelSpec]:
    """Catalog entries this machine can run AND has verified on disk.

    Both halves matter. Advertising a model we have the RAM for but not the
    file would take a subjob and then spend minutes downloading it while the
    customer's batch waits; advertising a file we cannot fit would take one and
    fail. `warm_models` is what puts the file there, ahead of advertising it;
    without that step nothing would ever download a model, because a node is
    only routed work for models it already advertises.
    """
    if not runtime_available():
        return []
    cat = catalog if catalog is not None else load_catalog()
    ram = (_usable_ram_gb() + _loaded_gb() - ram_reserve_gb()) if ram_gb is None else ram_gb
    out = []
    for spec in cat.values():
        if getattr(spec, "chat_template_kwargs", None) and not jinja2_safe():
            continue        # never advertise a model whose template this node cannot render safely
        if spec.model_id != _loaded_id() and ram < spec.min_ram_gb:
            continue
        if not pin_allows(spec.model_id):
            continue        # BP-N1: never advertise a model outside the owner's ticks, or before they are known
        if not _verified_path(spec):
            continue
        out.append(spec)
    return out


# Free disk to leave after a fetch. A catalogue could hold several 7B models,
# and filling an operator's disk is a way to lose a node permanently. We do not
# report their disk usage (that is deliberately not ours to watch) but we do
# refuse to be the process that exhausts it.
DISK_HEADROOM_GB = float(os.environ.get("MESHEMBED_GGUF_DISK_HEADROOM_GB", "5"))


def _free_disk_gb(path: Path) -> Optional[float]:
    try:
        import shutil
        target = path if path.exists() else path.parent
        return shutil.disk_usage(str(target)).free / (1024 ** 3)
    except Exception:
        return None


# Models retired by the operator (a licence that forbids our use, LIC-M3 2026-11-02): never fetched, and the daemon
# DELETES its own cached copy (the weights, the .verified sidecar, a partial download). model_id -> file name, because
# a retired model is no longer in llm_catalog.json. Must equal backend/app/model_aliases.RETIRED's keys (a test pins it).
RETIRED: Dict[str, str] = {
    "meshembed/qwen2.5-3b-instruct-q4": "Qwen2.5-3B-Instruct-Q4_K_M.gguf",   # Qwen research licence: non-commercial
}


def prune_retired(cache_dir: Optional[Path] = None) -> List[str]:
    """Delete this node's cached artifacts of RETIRED models. -> the file names removed. Never raises."""
    base = CACHE_DIR if cache_dir is None else cache_dir
    removed: List[str] = []
    for model_id, fname in RETIRED.items():
        art = base / fname
        for f in (art, art.with_suffix(art.suffix + ".verified"), art.with_suffix(".part")):
            try:
                if f.is_symlink() or f.exists():
                    f.unlink()
                    removed.append(f.name)
            except OSError as exc:
                log.warning("llm: could not remove retired %s (%s): %s", model_id, f.name, type(exc).__name__)
        if any(n.startswith(Path(fname).stem) for n in removed):
            log.warning("llm: removed the cached copy of retired %s (licence)", model_id)
    return removed


def warm_models(pinned: Optional[List[str]] = None) -> List[str]:
    """Fetch catalogue models this machine could serve but does not yet have.

    This is what makes a model SPREAD. Without it the node is deadlocked: it
    advertises only models already on disk, it is only routed work for models
    it advertises, and the only download path runs while serving that work. A
    fresh node would sit there forever with a catalogue it never acts on.

    What it will not do:

    - Fetch for a machine that cannot run the model anyway (available RAM, not
      installed -- same test `servable_models` applies).
    - Fetch outside the operator's "field of play". When the operator has
      pinned models in the dashboard, that list is the whole permission: an
      unpinned model is not downloaded, not just not served. Reusing the
      existing control rather than inventing a second one.
    - Fill the disk. Refuses when free space would drop under DISK_HEADROOM_GB.

    Returns the model_ids actually fetched. Never raises: warming is
    best-effort and a node that cannot warm must keep serving embeddings.
    """
    prune_retired()                            # LIC-M3: before any fetch, whether or not the runtime is here
    if not runtime_available():
        return []
    try:
        catalog = load_catalog()
        if not catalog:
            return []
        allowed = set(pinned) if pinned else None
        set_pinned(pinned)          # the same list the poll applied (BP-N2: a warm pass only runs with a reply's list)
        # WF-C1 / WF-D1: the owner's guards first. A gated pass touches no network and fetches nothing; the reason is
        # logged once per change and reported as the class "guard" for the ticked models it holds back.
        gate = fetch_gate()
        _log_gate(gate)
        fetched: List[str] = []
        missing: Dict[str, str] = {}
        structural = _structural_ram_gb()
        reserve = _download_reserve_gb()
        cap = _owner_cap_gb()
        for spec in catalog.values():
            if allowed is not None and spec.model_id not in allowed:
                log.info("llm: not fetching %s -- not in this node's pinned models "
                         "(pin it in the node drawer to allow the download)", spec.model_id)
                continue
            if _verified_path(spec) is not None:
                _skip_logged(spec.model_id, None)
                continue                       # already here
            # WF-3 / WF-3b: the DOWNLOAD decision is STRUCTURAL: could this machine ever run it next to the owner's
            # reserve and under the owner's cap? Not this moment's free memory: whether an item may RUN stays gated
            # live by fits_now() at load and the backend's capacity_fit. The cgroup budget bounds total (N-23711).
            if cap is not None and cap < spec.min_ram_gb:
                missing[spec.model_id] = "ram_cap"
                _skip_logged(spec.model_id, "ram_cap", f"owner cap {cap:.1f} GB < needs {spec.min_ram_gb:.1f} GB")
                continue
            if structural - reserve < spec.min_ram_gb:
                missing[spec.model_id] = "ram_structural"
                _skip_logged(spec.model_id, "ram_structural",
                             f"room {structural:.1f} GB - reserve {reserve:.1f} GB < needs {spec.min_ram_gb:.1f} GB")
                continue
            free = _free_disk_gb(CACHE_DIR)
            if free is not None and free - (spec.size_mb / 1024.0) < DISK_HEADROOM_GB:
                missing[spec.model_id] = "disk"
                _skip_logged(spec.model_id, "disk", f"would leave under {DISK_HEADROOM_GB:.1f} GB free")
                continue
            if gate is not None:
                missing[spec.model_id] = "guard"
                continue
            if _in_backoff(spec.model_id):
                missing[spec.model_id] = "fetch_error"
                continue
            _skip_logged(spec.model_id, None)
            if ensure_model(spec) is not None:
                _FETCH_FAILS.pop(spec.model_id, None)
                fetched.append(spec.model_id)
            else:
                _record_fetch_failure(spec.model_id)
                missing[spec.model_id] = "fetch_error"
        global _MISSING
        _MISSING = missing if allowed is not None else {}
        return fetched
    except Exception as exc:                   # pragma: no cover - defensive
        log.warning("llm: warm pass failed (%s); node keeps serving embeddings", exc)
        return []


# ── WARM_FETCH (P1-SPREAD; auditor DESIGN GO 2026-11-09T10:20:10Z, WF-1..WF-5 + WF-C1..WF-C3 + WF-D1 / WF-D2,
#    WF-3b accepted 10:51:29Z) ──────────────────────────────────────────────────────────────────────────────
# The reason classes a ticked model is not on disk (WF-D2: the class only, never paths or numbers in the payload).
MISSING_CLASSES = ("ram_structural", "ram_cap", "disk", "guard", "fetch_error")
_MISSING: Dict[str, str] = {}                     # model_id -> class, from the last warm pass (ticked models only)
_SKIP_LOGGED: Dict[str, str] = {}                 # model_id -> the reason last logged (WF-1: log on change only)
_GATE_LOGGED: List[Optional[str]] = [None]        # the gate reason last logged
_FETCH_FAILS: Dict[str, Tuple[int, float]] = {}   # model_id -> (failures, monotonic time it may be tried again)
FETCH_BACKOFF_BASE_S = 1800.0                     # WF-C3: 30 min, doubling, capped at 24 h
FETCH_BACKOFF_CAP_S = 86400.0


def _structural_ram_gb() -> float:
    """Total memory this daemon could ever have: host total, bounded by its cgroup budget (memory.high / .max)."""
    total = _total_ram_gb()
    try:
        from .membudget import cgroup_memory
        lim = cgroup_memory().get("limit")
        if lim:
            g = lim / (1024 ** 3)
            total = min(total, g) if total else g
    except Exception:
        pass
    return total


def _download_reserve_gb() -> float:
    """WF-3b: the larger of the node's reserve (MESHEMBED_RAM_RESERVE_MB) and the owner's reserve_ram_gb."""
    owner = 0.0
    try:
        v = (_current_limits() or {}).get("reserve_ram_gb")
        owner = float(v) if v is not None else 0.0
    except (TypeError, ValueError):
        owner = 0.0
    return max(ram_reserve_gb(), owner)


def _owner_cap_gb() -> Optional[float]:
    try:
        v = (_current_limits() or {}).get("max_ram_gb")
        return float(v) if v is not None else None
    except (TypeError, ValueError):
        return None


def fetch_gate() -> Optional[str]:
    """WF-C1: None when a weights download may start now, else why not: the laptop guards (battery, heat, only when
    idle), the owner's pause marker, or a metered link. The same checks that stop the daemon pulling work."""
    limits = _current_limits() or {}
    try:
        from . import pause as _pause
        if _pause.paused():
            return "paused"
    except Exception:
        pass
    try:
        # auditor-3 (12-30 14:17:12Z): no download starts while an owner-memory act lasts (a run that is on may end)
        from . import owner_memory_duty as _omd
        if _omd.acting():
            return "owner_memory"
    except Exception:
        return "owner_memory"   # a rule that cannot answer while the owner's memory is short blocks the download
    try:
        from . import resources as _res
        r = _res.power_block_reason(limits)
        if r is not None:
            return str(r)
        if _res.too_hot(limits) is not None:
            return "too_hot"
        r = _res.idle_only_block(limits)
        if r is not None:
            return str(r)
        if not _res.weights_fetch_allowed(limits):
            return "metered"
    except Exception:
        return None                                # a guard that cannot answer never blocks (as the pull gate)
    return None


def _log_gate(gate: Optional[str]) -> None:
    if gate != _GATE_LOGGED[0]:
        if gate is not None:
            log.warning("llm: warm pass held: %s -- no model downloads until it clears", gate)
        elif _GATE_LOGGED[0] is not None:
            log.warning("llm: warm pass no longer held (%s cleared)", _GATE_LOGGED[0])
        _GATE_LOGGED[0] = gate


def _skip_logged(model_id: str, reason: Optional[str], detail: str = "") -> None:
    """WF-1: a skipped ticked model is logged at WARNING with its numbers, once per change of reason."""
    if reason is None:
        _SKIP_LOGGED.pop(model_id, None)
        return
    if _SKIP_LOGGED.get(model_id) != reason:
        log.warning("llm: not fetching %s -- %s (%s)", model_id, reason, detail)
        _SKIP_LOGGED[model_id] = reason


def _in_backoff(model_id: str, now: Optional[float] = None) -> bool:
    st = _FETCH_FAILS.get(model_id)
    return bool(st) and (time.monotonic() if now is None else now) < st[1]


def _record_fetch_failure(model_id: str, now: Optional[float] = None) -> None:
    n = _FETCH_FAILS.get(model_id, (0, 0.0))[0] + 1
    wait = min(FETCH_BACKOFF_BASE_S * (2 ** (n - 1)), FETCH_BACKOFF_CAP_S)
    _FETCH_FAILS[model_id] = (n, (time.monotonic() if now is None else now) + wait)
    log.warning("llm: fetch of %s failed (%d in a row) -- next try in %d min", model_id, n, int(wait // 60))


def reset_fetch_backoff() -> None:
    """WF-C3: a pin change or a mirror change is a new situation: every model may be tried again at once."""
    _FETCH_FAILS.clear()


def readiness() -> Dict[str, Any]:
    """Why this machine is, or is not, serving generation.

    "Not ready" has five quite different causes and the operator cannot tell
    them apart from the dashboard: the runtime was never installed, the node
    has nowhere to fetch weights from, the machine is too small for anything
    in the catalogue, the disk is too full, or it simply has not warmed yet.
    Before this, all five looked identical -- a switch stuck on "installing".

    Cheap enough for every poll: no downloads, no model loads, one statvfs.
    Never raises; a node that cannot answer reports `unknown` rather than
    breaking its own poll.
    """
    out: Dict[str, Any] = {
        "runtime": False, "mirror": False, "models_ready": 0,
        "catalog": 0, "fits": 0, "ram_gb": None, "free_disk_gb": None,
        "blocked": "unknown",
    }
    try:
        out["runtime"] = runtime_available()
        out["gpu"] = {**gpu_info(), "offload": bool(out["runtime"] and gpu_offload_available())}
        out["mirror"] = bool(MIRROR)
        catalog = load_catalog()
        out["catalog"] = len(catalog)
        ram = _usable_ram_gb() + _loaded_gb()          # what we hold is reclaimable
        out["ram_gb"] = round(ram, 1)
        out["reserve_gb"] = round(ram_reserve_gb(), 1)
        fits = [s for s in catalog.values()
                if ram - ram_reserve_gb() >= s.min_ram_gb or s.model_id == _loaded_id()]
        out["fits"] = len(fits)
        # BP-N1: only what the node may advertise counts as ready (a model on disk outside the ticks does not).
        out["models_ready"] = sum(1 for s in fits if pin_allows(s.model_id) and _verified_path(s) is not None)
        free = _free_disk_gb(CACHE_DIR)
        out["free_disk_gb"] = None if free is None else round(free, 1)

        permitted = [s for s in fits if _PINNED is None or s.model_id in _PINNED]
        missing = [s for s in permitted if _verified_path(s) is None]
        out["source"] = bool(MIRROR) or any(s.url for s in (missing or permitted))
        if _LAST_FETCH_ERROR:
            out["last_fetch_error"] = dict(_LAST_FETCH_ERROR)
        # WF-5 / WF-D2: each TICKED generation model not on disk, with the class of the reason only.
        out["pinned_missing"] = [{"model_id": m, "reason": c} for m, c in sorted(_MISSING.items())
                                 if c in MISSING_CLASSES and _PINNED is not None and m in _PINNED
                                 and m in catalog and _verified_path(catalog[m]) is None]

        if not out["runtime"]:
            from . import cpu_guard, safe_mode
            v = cpu_guard.verdict() if cpu_guard.runtime_installed() and not safe_mode.active() else None
            if safe_mode.active():
                out["blocked"] = "safe_mode"     # crash-looped: optional subsystems off
            elif v is not None and not v["ok"]:
                out["blocked"] = v["reason"]     # cpu_unsupported | runtime_probe_failed
                out["cpu"] = {k: v[k] for k in ("missing", "probe")}
            else:
                out["blocked"] = "no_runtime"    # operator has not opted in
        elif out["models_ready"]:
            out["blocked"] = None                # serving
        elif not fits:
            out["blocked"] = "insufficient_ram"  # smallest model does not fit
        elif not permitted:
            out["blocked"] = "not_pinned"        # fits, but the operator has not allowed it
        elif not out["source"]:
            out["blocked"] = "no_mirror"         # nowhere to fetch weights from
        elif free is not None and missing and all(
                free - (s.size_mb / 1024.0) < DISK_HEADROOM_GB for s in missing):
            # The SAME rule warm_models applies before fetching. Readiness used
            # to test only `free < headroom`, so a node with room for the
            # headroom but not the file answered `warming` for ever and never
            # started a download.
            out["blocked"] = "insufficient_disk"
        elif _LAST_FETCH_ERROR:
            out["blocked"] = "fetch_failed"      # tried and failed; see last_fetch_error
        else:
            out["blocked"] = "warming"           # fetching, or about to
    except Exception as exc:                     # pragma: no cover - defensive
        log.debug("llm: readiness unavailable (%s)", exc)
    return out


def _offload_facts(klass: Dict[str, Any]) -> Dict[str, Any]:
    try:
        layers = gpu_layers_choice(offload=bool(klass.get("gpu_offload")))
    except Exception:
        return {}
    return {"offload": "gpu" if (klass.get("gpu_offload") and layers != 0) else "none", "gpu_layers": layers}


# ---- HASFILE (0.3.87; auditor design GO 2026-11-20T16:19:18Z, H1-H6; docs/DESIGN_HASFILE_SERVE_ONLY_2026-11-20.md) ----
# F-1 keeps a serve_only model out of `installed_models` (never advertised for a batch job). The split-serve planner still needs to know
# which nodes HOLD its bytes (has_file). This is a SEPARATE report, never merged into installed_models: the verified file at the path the
# serve launcher uses. A CLAIM only (the backend treats it as one; launch re-checks the bytes: PIN OK / G2 OK). Never fetches.
SERVE_MODELS_DIR = Path("/srv/mesh-di/models")
SERVE_FILES_MAX = 8
_SERVE_VERIFYING: set = set()
_SERVE_LOCK = threading.Lock()
# FB-SCOPE 3a (2026-12-16): ONE background hash read at a time, node-wide, so the read cap is not multiplied across verifies.
_VERIFY_SLOT = threading.Lock()


def _serve_state_path() -> Path:
    return Path.home() / ".meshembed" / "serve-file-verified.json"


PLACED_OWNER_UID = 0          # the launcher places root-owned files; a test overrides it


def placed_record_ok(sha: str, models_dir: Optional[Path] = None, state: Optional[Path] = None, owner_uid: Optional[int] = None) -> bool:
    """0.3.91 FIX B: is the placed copy of `sha` one the daemon already hash-verified? True only when the placed file is a
    regular, single-link, root-owned, non-symlink file (_serve_file_stat) AND the persisted serve record says ok for the SAME
    size, mtime_ns and inode. A GATE for skipping the staging copy, NOT an integrity proof: the record is daemon-writable, and
    the unit's ExecStartPre G2 re-hashes the placed model at every start. Any doubt = False = the copy as today (fail-safe)."""
    try:
        st = _serve_file_stat(Path(models_dir or SERVE_MODELS_DIR) / f"{sha}.gguf",
                              PLACED_OWNER_UID if owner_uid is None else owner_uid)
        if st is None:
            return False
        r = _serve_record(state or _serve_state_path()).get(sha)
        return (isinstance(r, dict) and r.get("ok") is True and r.get("size") == st.st_size
                and r.get("mtime_ns") == st.st_mtime_ns and r.get("ino") == st.st_ino)
    except Exception:
        return False


def _serve_record(state: Path) -> Dict[str, Any]:
    try:
        rec = json.loads(state.read_text(encoding="utf-8"))
        return rec if isinstance(rec, dict) else {}
    except Exception:
        return {}


def _serve_file_stat(path: Path, owner_uid: int = 0):
    """lstat of a regular, single-link, root-owned file that is not a symlink (what the launcher's place_model leaves); else None."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    import stat as _stat
    if not _stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != owner_uid:
        return None
    return st


def _serve_hash_and_record(sha: str, path: Path, st, state: Path) -> None:
    """Hash on a quiet disk under the node's read cap (DISK-AWARE), record (size, mtime_ns, ino) only when the digest equals the pin."""
    try:
        with _VERIFY_SLOT:
            cap = read_cap.cap_from_limits(_current_limits())
            read_cap.wait_until_idle(cap)
            read_cap.probe(path, cap)
            limiter = read_cap.RateLimiter(cap)
            h = hashlib.sha256()
            with path.open("rb") as fh:
                for block in iter(lambda: fh.read(_DOWNLOAD_CHUNK), b""):
                    limiter.wait(len(block))
                    h.update(block)
        good = h.hexdigest() == sha
        if not good:
            log.warning("llm: serve file %s does not hash to its pin; not reporting it (not re-hashed until the file changes)", sha[:12])
        # F1 (auditor 16:30:38Z): a NEGATIVE result is recorded too, keyed by (size, mtime_ns, ino): the same bad file is not re-hashed
        # (18 GB on 187) on every poll, only when it changes.
        with _SERVE_LOCK:                          # FB-SCOPE 3b: the read-modify-write is one locked step
            rec = _serve_record(state)
            rec[sha] = {"size": st.st_size, "mtime_ns": st.st_mtime_ns, "ino": st.st_ino, "ok": good}
            state.parent.mkdir(parents=True, exist_ok=True)
            tmp = state.with_name(f"{state.name}.{secrets.token_hex(4)}.tmp")   # unique per write: no shared .tmp
            tmp.write_text(json.dumps(rec), encoding="utf-8")
            os.replace(tmp, state)
    except Exception as exc:
        log.info("llm: serve file %s not verified this time (%s)", sha[:12], type(exc).__name__)
    finally:
        with _SERVE_LOCK:
            _SERVE_VERIFYING.discard(sha)


def serve_files(catalog: Optional[Dict[str, ModelSpec]] = None, models_dir: Optional[Path] = None, state: Optional[Path] = None,
                owner_uid: int = 0, start=None) -> List[dict]:
    """[{model_id, sha}] for each serve_only catalogue model whose pinned bytes are at models_dir/<sha>.gguf (root-owned regular file) and were
    verified (cached by size + mtime_ns + inode, so a replaced file is re-hashed). An unverified file starts ONE background verify and is not
    reported until it passes. Linux only; bounded; never raises."""
    try:
        if os.name == "nt":
            return []
        cat = catalog if catalog is not None else load_catalog(include_serve_only=True)
        d = models_dir or SERVE_MODELS_DIR
        sp = state or _serve_state_path()
        rec = _serve_record(sp)
        out: List[dict] = []
        for spec in cat.values():
            # FB-SCOPE (2026-12-16): the RECORD covers every catalogue model with a sha and a placed file; the CLAIM (out) stays
            # serve_only, so routing does not change. Preconditions in _serve_file_stat and placed_record_ok are unchanged.
            if not spec.sha256:
                continue
            serve_only = bool(getattr(spec, "serve_only", False))
            path = d / f"{spec.sha256}.gguf"
            st = _serve_file_stat(path, owner_uid)
            if st is None:
                continue
            r = rec.get(spec.sha256)
            if isinstance(r, dict) and r.get("size") == st.st_size and r.get("mtime_ns") == st.st_mtime_ns and r.get("ino") == st.st_ino:
                if serve_only and r.get("ok", True):
                    out.append({"model_id": spec.model_id, "sha": spec.sha256})
                continue                                # a recorded NEGATIVE for this exact file: neither reported nor re-hashed (F1)
            with _SERVE_LOCK:
                if spec.sha256 in _SERVE_VERIFYING:
                    continue
                _SERVE_VERIFYING.add(spec.sha256)
            job = lambda sha=spec.sha256, p=path, s=st: _serve_hash_and_record(sha, p, s, sp)
            (start or (lambda fn: threading.Thread(target=fn, daemon=True, name="serve-file-verify").start()))(job)
        return out[:SERVE_FILES_MAX]
    except Exception as exc:                       # pragma: no cover - defensive
        log.debug("llm: serve_files failed (%s)", exc)
        return []


def installed_llm_models() -> List[dict]:
    """The daemon's /get_job + /register payload shape, matching the encoder's.

    Same three keys as `Encoder.installed_models` on purpose: the backend's
    model filter is one SQL predicate over `nodes.installed_models` and it must
    not need to know which runtime produced an entry.
    """
    klass = execution_class()
    return [
        {
            "model_id": s.model_id,
            "sha": s.sha256,
            "last_used_at": 0.0,
            # Extra keys ride along harmlessly: the backend reads model_id and
            # sha, and its jsonb containment filter is satisfied by a superset.
            "exec_class": klass.get("class_id"),
            "runtime": klass.get("runtime"),
            "simd": klass.get("simd"),
            "gpu_offload": klass.get("gpu_offload"),
            "os": klass.get("os"),
            # What is USED, not what the build can do (DESIGN_EXEC_CLASS_REFERENCES 3.2): a build
            # that can offload but runs 0 GPU layers computes on its CPU kernels. Telemetry only.
            **_offload_facts(klass),
            # Resident now: needs no new memory (the backend's capacity gate).
            **({"loaded": True} if s.model_id == _loaded_id() else {}),
            # How weights are held (v0.3.74): "no_mmap" = all anon, so the backend may use the
            # model's measured anon working set (ram_required_anon_mb); "mmap" = the old figure.
            "load_mode": load_mode(),
        }
        # OWNER-MEM: while the act lasts only the resident model is offered (a model that is not resident would be
        # loaded for the piece, and the owner's memory is what it takes)
        for s in servable_models()
        if _OWNER_ROOM() or s.model_id == _loaded_id()
    ]


def load_mode() -> str:
    """'no_mmap' when this daemon loads LLMs on the CPU without mmap (the _load() rule), else
    'mmap' (GPU offload, or the MESHEMBED_LLM_USE_MMAP=1 escape hatch)."""
    if os.environ.get("MESHEMBED_LLM_USE_MMAP") == "1":
        return "mmap"
    try:
        return "no_mmap" if gpu_layers_choice() == 0 else "mmap"
    except Exception:
        return "mmap"


def _artifact_path(spec: ModelSpec) -> Path:
    return CACHE_DIR / spec.file


def forget_verified(spec: ModelSpec) -> None:
    """A wrong sum of this model (b3, auditor-3 20:24:02Z, 2): the cache's record of the file is thrown away, never the file. Its
    .verified sidecar and the block memory of the file go; the next ensure reads the file whole, once, and loads it anew if it is
    wrong. The file itself may be the owner's: it is not deleted here."""
    path = _artifact_path(spec)
    sidecar = path.with_suffix(path.suffix + ".verified")
    try:
        sidecar.unlink()
    except FileNotFoundError:
        pass
    model_blocks.forget_path(path)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(_DOWNLOAD_CHUNK), b""):
            h.update(block)
    return h.hexdigest()


_BLOCKS_DIR = CATALOG_PATH.with_name("llm_blocks")


def _blocks_for(spec: ModelSpec):
    """(manifest, required). required=False: no manifest named, use the whole-file path. required=True with a None
    manifest: one is named but cannot be trusted -- the caller must refuse the model (fail closed)."""
    if not spec.blocks_manifest and not spec.blocks_manifest_sha256:
        return None, False
    name = spec.blocks_manifest
    if not name or not spec.blocks_manifest_sha256 or "/" in name or "\\" in name or ":" in name or name.startswith("."):
        log.error("llm: %s has an incomplete or unsafe block manifest entry -- refusing to serve it", spec.model_id)
        return None, True
    m = model_blocks.load_manifest(_BLOCKS_DIR / name, spec.blocks_manifest_sha256, spec.sha256)
    if m is None:
        log.error("llm: %s block manifest %s does not verify against its pin -- refusing to serve it", spec.model_id, name)
    return m, True


_DEFERRED: set = set()      # model ids whose cold read was deferred / refused by the read cap: present on disk, NOT missing


def _verified_path(spec: ModelSpec) -> Optional[Path]:
    """The artifact, if it is present and its bytes are the pinned ones.

    The digest is cached in a sidecar so a 4 GB file is not re-hashed on every
    poll; the sidecar is only trusted when the file's size and mtime match what
    was recorded, so a replaced file is re-verified.
    """
    path = _artifact_path(spec)
    if not path.exists():
        return None
    manifest, required = _blocks_for(spec)
    if required:
        if manifest is None:
            return None
        limiter = None
        if model_blocks.needs_read(path, manifest):
            # DISK-AWARE item 4: a cold read starts only on a quiet disk and with a cap proven to hold; otherwise it does not start
            # (and the file is NOT re-downloaded: ensure_model() sees the deferral). Never an unthrottled fallback.
            cap = read_cap.cap_from_limits(_current_limits())
            try:
                read_cap.wait_until_idle(cap)
                read_cap.probe(path, cap)
                limiter = read_cap.RateLimiter(cap)
            except read_cap.ReadCapError as exc:
                log.warning("llm: %s cold read not started: %s", spec.model_id, exc)
                _record_fetch_error(spec, f"read cap: {exc}")
                _DEFERRED.add(spec.model_id)
                return None
            _DEFERRED.discard(spec.model_id)
        ok, _read, _total = model_blocks.verify_file(path, manifest, limiter)
        if not ok:
            log.error("llm: %s failed block verification -- refusing to serve it", spec.model_id)
            return None
        return path
    stat = path.stat()
    sidecar = path.with_suffix(path.suffix + ".verified")
    try:
        rec = json.loads(sidecar.read_text(encoding="utf-8"))
        if (
            rec.get("sha256") == spec.sha256
            and rec.get("size") == stat.st_size
            and rec.get("mtime") == int(stat.st_mtime)
        ):
            return path
    except Exception:
        pass

    actual = _sha256_file(path)
    if actual != spec.sha256:
        log.error(
            "llm: %s failed verification (want %s, got %s) -- refusing to serve it",
            spec.model_id, spec.sha256[:12], actual[:12],
        )
        return None
    try:
        sidecar.write_text(
            json.dumps({"sha256": actual, "size": stat.st_size, "mtime": int(stat.st_mtime)}),
            encoding="utf-8",
        )
    except Exception:                              # pragma: no cover - best effort
        pass
    return path


# One download per model at a time. Node 23711 (2026-09-27): the warm pass is
# started from three places (boot, a pins change, a mirror change) and a job can
# need the model meanwhile; with nothing serialising them two threads wrote the
# same .part file, one renamed it away and the other failed with
# FileNotFoundError, and the 3B was fetched again every ~40 s.
_FETCH_LOCKS: Dict[str, threading.Lock] = {}
_FETCH_LOCKS_GUARD = threading.Lock()


def _fetch_lock(model_id: str) -> threading.Lock:
    with _FETCH_LOCKS_GUARD:
        return _FETCH_LOCKS.setdefault(model_id, threading.Lock())


def ensure_model(spec: ModelSpec, timeout: int = 1800) -> Optional[Path]:
    """Return a verified artifact, downloading it from our mirror if needed.

    Downloads to a temporary name and renames only after the digest matches, so
    an interrupted download can never be picked up as a usable model by the
    next poll. Single-flight per model: a second caller waits for the first and
    then finds the verified file instead of downloading it again.
    """
    path = _verified_path(spec)
    if path is not None:
        return path
    if spec.model_id in _DEFERRED and _artifact_path(spec).exists():
        return None                          # the read cap deferred the cold read: the file is there, do not fetch it again
    with _fetch_lock(spec.model_id):
        path = _verified_path(spec)          # another thread may have finished it
        if path is not None:
            return path
        if spec.model_id in _DEFERRED and _artifact_path(spec).exists():
            return None
        return _download(spec, timeout)


class _BadBlock(Exception):
    pass


def _download(spec: ModelSpec, timeout: int) -> Optional[Path]:
    url = _source_url(spec)
    if not url:
        log.warning("llm: %s not on disk and has no source -- no mirror is set and "
                    "the catalogue carries no upstream url", spec.model_id)
        _record_fetch_error(spec, "no_source")
        return None
    try:
        from .resources import weights_fetch_allowed
        import time as _time
        now = _time.monotonic()
        if _METERED_UNTIL.get(spec.model_id, 0.0) > now:      # refused a moment ago: no new try, no new line (MAIN 01:49:05Z, 1)
            _record_fetch_error(spec, "metered_network")
            return None
        if not weights_fetch_allowed(_current_limits()):
            if spec.model_id not in _METERED_SAID:             # the line is written when the answer changes, not at every try
                _METERED_SAID[spec.model_id] = True
                log.warning("llm: %s not fetched -- this network reports itself as metered", spec.model_id)
            _METERED_UNTIL[spec.model_id] = now + METERED_TRY_EVERY_S   # one try a minute while it stays so
            _record_fetch_error(spec, "metered_network")       # a word of its own: the duty and the console say it (MAIN 01:22:14Z, 2)
            return None
        _METERED_SAID.pop(spec.model_id, None)
        _METERED_UNTIL.pop(spec.model_id, None)
        _err = last_fetch_error()                             # the network is allowed again: a metered word of THIS model goes now,
        if _err and _err.get("model_id") == spec.model_id and _err.get("error") == "metered_network":   # not after the download
            clear_last_fetch_error(spec.model_id)            # (auditor MAIN 02:24:03Z); another error of the model stays
    except Exception:
        pass

    # SERVE-DISK-1 G1: a fetch may not take the disk under the headroom floor. Until now only warm_models asked, so a serve
    # plan's ensure_model call could fill the disk. Same figure (the catalogue size_mb), same floor, same fail-closed
    # "cannot read free space = no refusal" as the warm pass.
    free = _free_disk_gb(CACHE_DIR)
    if free is not None and free - (spec.size_mb / 1024.0) < DISK_HEADROOM_GB:
        log.warning("llm: %s not fetched -- it would leave under %.1f GB free", spec.model_id, DISK_HEADROOM_GB)
        _record_fetch_error(spec, "disk_floor")
        return None
    import requests
    manifest, required = _blocks_for(spec)
    if required and manifest is None:
        _record_fetch_error(spec, "block manifest does not verify")
        return None
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    tmp = _artifact_path(spec).with_suffix(".part")
    log.info("llm: fetching %s (%d MB) from %s", spec.model_id, spec.size_mb,
             "the mirror" if MIRROR else "upstream")
    # Three attempts with backoff. A weight download is gigabytes over links we
    # do not control, and until now a single failure was final: nothing retried
    # it until the node restarted or its pins changed.
    last_exc = None
    for attempt, wait in enumerate(_FETCH_BACKOFF_S):
        if wait:
            time.sleep(wait)
        try:
            sv = model_blocks.StreamVerifier(manifest) if manifest else None
            with requests.get(url, stream=True, timeout=timeout) as resp:
                resp.raise_for_status()
                with tmp.open("wb") as fh:
                    for chunk in resp.iter_content(_DOWNLOAD_CHUNK):
                        if sv is not None and not sv.feed(chunk):
                            raise _BadBlock("a block of the download does not match the manifest")
                        fh.write(chunk)
            if sv is not None and not sv.finish():
                raise _BadBlock("the download's size or last block does not match the manifest")
            last_exc = None
            break
        except _BadBlock as exc:                   # wrong bytes are not retried: the mirror serves them every time
            tmp.unlink(missing_ok=True)
            log.error("llm: %s: %s -- discarded", spec.model_id, exc)
            _record_fetch_error(spec, f"block mismatch: {exc}")
            return None
        except Exception as exc:
            last_exc = exc
            log.error("llm: download of %s failed (attempt %d of %d): %s",
                      spec.model_id, attempt + 1, len(_FETCH_BACKOFF_S), exc)
            tmp.unlink(missing_ok=True)
    if last_exc is not None:
        _record_fetch_error(spec, f"download: {last_exc}")
        return None

    actual = spec.sha256 if manifest else _sha256_file(tmp)   # manifest: every block + the size were checked as it streamed
    if actual != spec.sha256:
        log.error(
            "llm: %s downloaded but digest is wrong (want %s, got %s) -- discarded",
            spec.model_id, spec.sha256[:12], actual[:12],
        )
        tmp.unlink(missing_ok=True)
        _record_fetch_error(spec, f"digest mismatch (got {actual[:12]})")
        return None
    tmp.rename(_artifact_path(spec))
    global _LAST_FETCH_ERROR
    if _LAST_FETCH_ERROR and _LAST_FETCH_ERROR.get("model_id") == spec.model_id:
        _LAST_FETCH_ERROR = None
    if manifest:
        return _artifact_path(spec)                  # every block was checked as it streamed; the first load re-verifies (racily clean)
    return _verified_path(spec)


class LlamaRunner:
    """One loaded GGUF at a time, guarded by a lock.

    One at a time because these are gigabytes: an LRU over two 7B models is a
    way to make a workstation swap. The lock is held across generation because
    llama.cpp's context is not safe to share, and because the node's whole
    point is to take one subjob at a time per worker anyway.
    """

    def __init__(self, threads: Optional[int] = None):
        self._lock = threading.RLock()
        self._model = None
        self._loaded_id: Optional[str] = None
        self._threads = threads
        self._last_used = time.monotonic()

    def unload_if_idle(self, ttl_s: Optional[float] = None, now: Optional[float] = None) -> bool:
        """Free the resident model when nothing has used it for `ttl_s`.

        A resident 7B nobody is using still holds gigabytes: N-23711 (2026-10-11)
        kept one above its 6 GB cgroup between canaries, swapping the host. The
        encoder has an LRU; this is the generation side's. Never waits on the
        lock: a model in use is not idle, so a busy runner is simply skipped.
        Returns True when it unloaded something.
        """
        ttl = idle_ttl_s() if ttl_s is None else ttl_s
        if ttl <= 0 or self._model is None:
            return False
        if not self._lock.acquire(blocking=False):
            return False
        try:
            t = time.monotonic() if now is None else now
            if self._model is None or t - self._last_used < ttl:
                return False
            mid = self._loaded_id
            self._model = None
            self._loaded_id = None
            global _LOADED
            _LOADED = None
            import gc
            gc.collect()
            log.info("llm: unloaded %s after %.0f s idle (MESHEMBED_LLM_IDLE_TTL_S=%s)",
                     mid, t - self._last_used, ttl)
            return True
        finally:
            self._lock.release()

    def holds_model(self) -> bool:
        """True while a batch model is resident (no lock: a read for the owner's act, which asks again)."""
        return self._model is not None

    def unload_for_owner(self) -> bool:
        """OWNER-MEM level 1 (auditor-3 18:35:58Z, point 1): a resident batch model that is not in use goes at once,
        whatever its idle time -- the owner's need is now. A runner in use holds the lock and is skipped; the act asks
        again on the next read. Returns True when it unloaded something."""
        if self._model is None:
            return False
        if not self._lock.acquire(blocking=False):
            return False
        try:
            if self._model is None:
                return False
            mid = self._loaded_id
            self._model = None
            self._loaded_id = None
            global _LOADED
            _LOADED = None
            import gc
            gc.collect()
            log.warning("llm: unloaded %s for the owner's memory (level 1, OWNER-MEM)", mid)
            return True
        finally:
            self._lock.release()

    def unload_for_split(self, model_id: str) -> bool:
        """CANARY-HOLD (b): the backend asks this node to drop its BATCH copy of `model_id` so a serve split of the
        same model can form. Only that model, and only between items: a runner in use holds the lock, so a busy
        runner is skipped and the next poll (the backend re-sends while it still wants it) tries again. The next poll's
        installed_models report then says loaded: false, which is the only thing the backend believes.
        Returns True when it unloaded something."""
        if self._model is None or self._loaded_id != model_id:
            return False
        if not self._lock.acquire(blocking=False):
            return False
        try:
            if self._model is None or self._loaded_id != model_id:
                return False
            self._model = None
            self._loaded_id = None
            global _LOADED
            _LOADED = None
            import gc
            gc.collect()
            log.info("llm: unloaded %s for a serve split (unload_models)", model_id)
            return True
        finally:
            self._lock.release()

    def _load(self, spec: ModelSpec):
        # OWNER-MEM (auditor-3 20:32:08Z, point 1): the batch model's load is our own, counted as the embedding one is
        from .own_load import begin as _own_begin, end as _own_end
        _own_begin()
        try:
            return self._load_inner(spec)
        finally:
            _own_end()

    def _load_inner(self, spec: ModelSpec):
        if not runtime_available():                # never import an unsafe runtime
            raise RuntimeError("runtime_unavailable")
        from llama_cpp import Llama
        path = ensure_model(spec)
        if path is None:
            raise RuntimeError(f"model_unavailable:{spec.model_id}")
        if self._model is not None:
            self._model = None                     # free before allocating
        log.info("llm: loading %s", spec.model_id)
        kwargs: Dict[str, Any] = {
            "model_path": str(path),
            "n_ctx": spec.context,
            "verbose": False,
            "logits_all": False,
        }
        # Honour the lend envelope: resources.apply_cpu_cap has already pinned
        # affinity and thread counts, and llama.cpp would otherwise spawn one
        # thread per visible core regardless (docs/NODE_RESOURCE_CAP.md).
        threads = self._threads or _capped_threads()
        if threads:
            kwargs["n_threads"] = threads
        layers = gpu_layers_choice()
        # CPU loads read the weights into the process (anon memory) instead of mmapping the
        # file (docs/FINDING_2026-10-12_MMAP_MEMORY_BUDGET.md): mapped weight pages are
        # reclaimable page cache, so under memory.high/max the kernel evicts the ones served
        # straight from the mapping and every token re-reads them from disk -- the N-23711
        # thrash -- and the cgroup budget cannot see them as the model's. Without mmap the whole
        # working set is anon: exactly what admission counts, never silently evicted. Load cost
        # measured 4.8 s vs 4.4 s (3B, cold). GPU offload keeps llama.cpp's default.
        # MESHEMBED_LLM_USE_MMAP=1 restores the old behaviour on a host that needs it.
        cpu_kw = {} if os.environ.get("MESHEMBED_LLM_USE_MMAP") == "1" else {"use_mmap": False}
        try:
            self._model = Llama(**kwargs, n_gpu_layers=layers, **(cpu_kw if layers == 0 else {}))
        except Exception as exc:
            if layers == 0:
                raise
            # A card that cannot hold the model (VRAM) or a driver that cannot
            # run this build must cost the node nothing but the offload: the
            # same weights load on the CPU, slower. Say so once.
            log.warning("llm: GPU offload failed for %s (%s) -- loading on CPU", spec.model_id, exc)
            self._model = Llama(**kwargs, n_gpu_layers=0, **cpu_kw)
        self._loaded_id = spec.model_id
        global _LOADED
        _LOADED = (spec.model_id, float(getattr(spec, "size_mb", 0) or 0) / 1024.0)
        return self._model

    def generate(self, spec: ModelSpec, item: dict, params: dict) -> Generation:
        """Run one item. Raises on failure -- never returns a plausible guess."""
        from . import cpu_load
        if cpu_load.enabled():                    # inert unless the platform/owner switched it on
            cpu_load.lower_thread_priority()      # before llama.cpp spawns its threads
        with self._lock:
            self._last_used = time.monotonic()
            load_seconds = 0.0
            if self._loaded_id == spec.model_id and self._model is not None:
                model = self._model
            else:
                _t_load = time.perf_counter()
                model = self._load(spec)
                load_seconds = time.perf_counter() - _t_load
            # Start every item from an EMPTY context. llama.cpp keeps the KV
            # cache of the previous call and re-uses any shared prefix, and
            # the tail of the prompt is then evaluated on a different batch
            # path than a cold prompt would be. Measured 2026-09-13 on a 7B
            # Q4 at T=0: the same prompt gave 107, 133 and 131 tokens on one
            # instance depending on what ran before it, and reset() restored
            # the cold output byte for byte (docs/LLM_DETERMINISM.md, "Instance reuse").
            # Without this, a node that has just served an item with the
            # same system prompt disagrees with a fresh node, and canaries
            # and twins would score honest hardware for it. The cost is
            # re-evaluating the prompt per item, which on the batch lane is
            # noise next to generation.
            model.reset()
            # Load-adaptive threads (DESIGN_LOAD_AWARE_NODES (1)): this item's generation and
            # prompt threads from the cores the host's own work leaves idle, never above the
            # owner's cap. Between items only; the determinism check covers 1/2/4/8 threads.
            threads = cpu_load.apply_to_model(model, self._threads or _capped_threads())
            t0 = time.perf_counter()
            call = _call_kwargs(params)
            fmt = params.get("response_format") or {}
            trie = None
            if fmt.get("type") == "labels":
                trie = _LabelTrie(model, list(fmt.get("labels") or []), _eos_ids(model))
            proc = _ConfidenceProcessor(trie)
            from llama_cpp import LogitsProcessorList
            call["logits_processor"] = LogitsProcessorList([proc])
            if item.get("messages") and getattr(spec, "chat_template_kwargs", None):
                # The model's own template, rendered HERE with the catalogue's
                # arguments (see ModelSpec.chat_template_kwargs), then a plain
                # completion under the same constraints.
                prompt = render_chat(model, spec, item["messages"])
                raw = dict(call)
                if (raw.pop("response_format", None) or {}).get("type") == "json_object":
                    grammar = _json_grammar()
                    if grammar is None:
                        raise RuntimeError("json_object_unsupported_by_runtime")
                    raw["grammar"] = grammar
                resp = model.create_completion(prompt=prompt, **raw)
                text = resp["choices"][0].get("text") or ""
            elif item.get("messages"):
                # The model's own chat template, out of the GGUF metadata. A
                # template rendered on the backend would be the wrong one for
                # every model but the one it was written for.
                resp = model.create_chat_completion(
                    messages=item["messages"], **call
                )
                text = (resp["choices"][0]["message"].get("content") or "")
            else:
                # create_completion does NOT accept response_format -- only
                # create_chat_completion does. Passing it raises TypeError, so
                # every prompt-style item asking for JSON failed permanently
                # while the identical request in `messages` form succeeded.
                #
                # The constraint is applied as a GRAMMAR instead, which this
                # call does support and which is what response_format compiles
                # to internally. Dropping the parameter silently was the other
                # option and it is worse: the customer asked for JSON and would
                # have got prose, with no error to explain it.
                raw = dict(call)
                if (raw.pop("response_format", None) or {}).get("type") == "json_object":
                    grammar = _json_grammar()
                    if grammar is not None:
                        raw["grammar"] = grammar
                    else:
                        raise RuntimeError("json_object_unsupported_by_runtime")
                resp = model.create_completion(prompt=item["prompt"], **raw)
                text = resp["choices"][0].get("text") or ""
            seconds = time.perf_counter() - t0

        self._last_used = time.monotonic()
        usage = resp.get("usage") or {}
        return Generation(
            text=text,
            input_tokens=int(usage.get("prompt_tokens") or 0),
            # The runtime's own counter, not an estimate: this is what the
            # customer is billed on and what the platform pays the operator
            # for (docs/BILLING_BASIS.md).
            output_tokens=int(usage.get("completion_tokens") or 0),
            confidence=proc.confidence(),
            seconds=seconds,
            model_sha=spec.sha256,
            load_seconds=load_seconds,
            threads=threads,
        )


_TEMPLATES: Dict[str, Any] = {}
# Jinja2 before 3.1.6 has known SANDBOX ESCAPES (CVE-2024-56326, CVE-2025-27516: the
# str.format / |attr("format") bypass). A template comes with the weights, so its
# author must not reach code execution: below this version the node neither
# advertises nor renders a templated model (security auditor, 098c7d9 review).
JINJA2_MIN = (3, 1, 6)


def jinja2_safe() -> bool:
    try:
        import jinja2
        parts = [int(p) for p in re.findall(r"\d+", jinja2.__version__)[:3]]
        return tuple((parts + [0, 0, 0])[:3]) >= JINJA2_MIN
    except Exception:
        return False


def render_chat(model, spec: "ModelSpec", messages: list) -> str:
    """Render the GGUF's own chat template with the catalogue's arguments.

    Compiled once per model file (keyed by its sha256) in Jinja's IMMUTABLE
    SANDBOX: a template is data that came with the weights, and the sandbox
    refuses attribute tricks (``''.__class__``) and mutation. The generation
    prompt is added, as llama-cpp-python's own formatter does. BOS/EOS are passed
    empty: the tokenizer adds a BOS itself where the model needs one.
    """
    if not jinja2_safe():
        raise RuntimeError("chat_template_runtime_unsafe:jinja2_below_3.1.6")
    tpl = _TEMPLATES.get(spec.sha256)
    if tpl is None:
        from jinja2.sandbox import ImmutableSandboxedEnvironment
        src = (getattr(model, "metadata", None) or {}).get("tokenizer.chat_template")
        if not src:
            raise RuntimeError("chat_template_missing")
        env = ImmutableSandboxedEnvironment(trim_blocks=True, lstrip_blocks=True)

        def _raise(msg):
            raise RuntimeError(f"chat_template_error:{str(msg)[:80]}")
        env.globals["raise_exception"] = _raise
        tpl = env.from_string(src)
        _TEMPLATES[spec.sha256] = tpl
    return tpl.render(messages=messages, add_generation_prompt=True, bos_token="", eos_token="",
                      **(spec.chat_template_kwargs or {}))


_JSON_GRAMMAR = None


def _json_grammar():
    """The JSON grammar llama.cpp ships, compiled once.

    Returns None if this runtime build has neither, so the caller can fail the
    subjob explicitly rather than quietly returning unconstrained prose for a
    request that asked for JSON.
    """
    global _JSON_GRAMMAR
    if _JSON_GRAMMAR is not None:
        return _JSON_GRAMMAR
    try:
        from llama_cpp.llama_grammar import JSON_GBNF, LlamaGrammar
        _JSON_GRAMMAR = LlamaGrammar.from_string(JSON_GBNF, verbose=False)
    except Exception as exc:              # pragma: no cover - build dependent
        log.warning("llm: no JSON grammar available in this runtime (%s)", exc)
        return None
    return _JSON_GRAMMAR


def _capped_threads() -> Optional[int]:
    """Threads llama.cpp may use, from the cap the daemon already applied."""
    for var in ("OMP_NUM_THREADS", "MKL_NUM_THREADS"):
        raw = os.environ.get(var)
        if raw:
            try:
                val = int(raw)
                if val > 0:
                    return val
            except ValueError:
                pass
    try:
        import psutil
        return len(psutil.Process().cpu_affinity()) or None
    except Exception:
        return None


def gpu_offload_available() -> bool:
    """True when this runtime build can put layers on a GPU (CUDA / Metal)."""
    if not runtime_available():
        return False
    try:
        from llama_cpp import llama_supports_gpu_offload
        return bool(llama_supports_gpu_offload())
    except Exception:
        return False


def gpu_layers_choice(env: Optional[Dict[str, str]] = None, offload: Optional[bool] = None) -> int:
    """How many layers to offload: MESHEMBED_LLM_GPU_LAYERS if set (0 = CPU),
    else all of them when the runtime supports offload, else none. Pure, so it
    is testable without a card."""
    e = os.environ if env is None else env
    raw = (e.get("MESHEMBED_LLM_GPU_LAYERS") or "").strip()
    if raw:
        try:
            return max(-1, int(raw))
        except ValueError:
            pass
    can = gpu_offload_available() if offload is None else offload
    return -1 if can else 0


_GPU_INFO: Optional[Dict[str, Any]] = None


def gpu_info() -> Dict[str, Any]:
    """What card this machine has, if any -- for the readiness report. One
    nvidia-smi call, cached; Apple Silicon by platform; never raises."""
    global _GPU_INFO
    if _GPU_INFO is not None:
        return _GPU_INFO
    info: Dict[str, Any] = {"name": None, "vram_mb": None, "driver": None, "kind": None}
    try:
        import platform, subprocess
        if platform.system() == "Darwin" and platform.machine() == "arm64":
            info.update(name="Apple Silicon", kind="metal")
        else:
            out = subprocess.run(
                ["nvidia-smi", "--query-gpu=name,memory.total,driver_version",
                 "--format=csv,noheader,nounits"],
                capture_output=True, text=True, timeout=5,
            ).stdout.strip().splitlines()
            if out:
                name, mem, drv = [x.strip() for x in out[0].split(",")[:3]]
                info.update(name=name, vram_mb=int(float(mem)), driver=drv, kind="cuda")
    except Exception:
        pass
    _GPU_INFO = info
    return info


def _call_kwargs(params: dict) -> Dict[str, Any]:
    """Translate our normalised parameters into llama.cpp's call signature."""
    out: Dict[str, Any] = {
        "max_tokens": int(params.get("max_tokens", 512)),
        "temperature": float(params.get("temperature", 0.0)),
    }
    if "top_p" in params:
        out["top_p"] = float(params["top_p"])
    if params.get("stop"):
        out["stop"] = list(params["stop"])
    if params.get("seed") is not None:
        out["seed"] = int(params["seed"])
    # Anti-repetition. The first real customer run looped inside a free-text
    # field ("USA, USA, USA...") at temperature 0; the schema cap bounds that,
    # a penalty discourages it. Forwarded only when asked for, so every
    # existing request generates exactly as before.
    for key in ("repeat_penalty", "frequency_penalty", "presence_penalty"):
        if params.get(key) is not None:
            out[key] = float(params[key])
    fmt = params.get("response_format") or {}
    kind = fmt.get("type")
    if kind == "json_object":
        # llama.cpp constrains generation with a JSON grammar, so a malformed
        # object becomes impossible rather than merely flagged afterwards.
        out["response_format"] = {"type": "json_object"}
    elif kind == "json_schema":
        # Constrained to THIS schema: the answer cannot lack a required key or
        # put a string where a number goes. Fewer output tokens, no repair.
        out["grammar"] = grammar_for_schema(fmt.get("schema") or {})
    # `labels` is applied in generate() by a logits processor (see
    # _ConfidenceProcessor), not a grammar: the processor both constrains the
    # answer to the label set and measures the model's confidence AMONG the
    # labels. `logprobs=` is deliberately not requested -- llama.cpp only
    # serves it with logits_all=True, ~2.4 GB of RAM on a 150k vocabulary.
    return out


def grammar_for_labels(labels: list):
    """A GBNF grammar that admits exactly one of `labels`."""
    from llama_cpp.llama_grammar import LlamaGrammar
    if not labels:
        raise RuntimeError("labels_empty")
    def q(l):
        esc = str(l).replace('\\', '\\\\').replace('"', '\\"')
        return '"' + esc + '"'
    return LlamaGrammar.from_string("root ::= " + " | ".join(q(l) for l in labels), verbose=False)


def grammar_for_schema(schema: dict):
    """A GBNF grammar derived from a JSON schema (llama.cpp's converter)."""
    import json as _json
    from llama_cpp.llama_grammar import LlamaGrammar
    return LlamaGrammar.from_json_schema(_json.dumps(schema), verbose=False)


class _LabelTrie:
    """Token sequences of the allowed labels, walked as the model generates.
    A label is tokenised as written and with a leading space, because a chat
    template may or may not leave the answer at the start of a line."""

    def __init__(self, model, labels: list, eos_ids: set):
        self.root: dict = {}
        self.eos_ids = set(eos_ids)
        for lab in labels:
            for text in (str(lab), " " + str(lab)):
                toks = model.tokenize(text.encode("utf-8"), add_bos=False, special=False)
                node = self.root
                for t in toks:
                    node = node.setdefault(int(t), {})
                node.setdefault("_end", True)

    def next_tokens(self, generated: tuple) -> set:
        node = self.root
        for t in generated:
            node = node.get(int(t))
            if node is None:
                return set(self.eos_ids)          # off the trie (cannot happen when masked)
        out = {k for k in node if k != "_end"}
        if node.get("_end"):
            out |= self.eos_ids
        return out


class _ConfidenceProcessor:
    """A llama.cpp logits processor that records log p(chosen token) per step.

    The processor at step t sees the token chosen at step t-1 (the last of
    input_ids), so it scores it against the distribution it stored at t-1.
    With a label trie it also masks the distribution to the allowed next
    tokens, so the recorded probability is renormalised over the labels --
    the model's confidence among the answers it was allowed to give. Without
    a trie (JSON, text) the probability is under the raw distribution, with
    a grammar applied afterwards by the sampler; structural tokens a grammar
    forces can then read as "unsure", which makes that number conservative.
    """

    def __init__(self, trie: Optional[_LabelTrie] = None):
        self.trie = trie
        self.n_prompt: Optional[int] = None
        self.prev = None
        self.logps: list = []

    def __call__(self, input_ids, scores):
        import numpy as np
        ids = np.asarray(input_ids)
        if self.n_prompt is None:
            self.n_prompt = len(ids)
        gen = tuple(int(t) for t in ids[self.n_prompt:])
        if self.prev is not None and gen:
            self.logps.append(self._logp(self.prev, gen[-1]))
        if self.trie is not None:
            allowed = self.trie.next_tokens(gen)
            masked = np.full(scores.shape, -np.inf, dtype=scores.dtype)
            idx = [i for i in allowed if 0 <= i < scores.shape[-1]]
            if idx:
                masked[idx] = scores[idx]
                scores = masked
        self.prev = np.array(scores, dtype=np.float32, copy=True)
        return scores

    @staticmethod
    def _logp(logits, tok: int) -> float:
        import numpy as np
        m = float(np.max(logits))
        if not np.isfinite(m):
            return -50.0
        lse = m + float(np.log(np.sum(np.exp(logits - m))))
        v = float(logits[tok]) - lse if 0 <= tok < logits.shape[-1] else -50.0
        return v if v == v and v > -1e9 else -50.0

    def confidence(self) -> Optional[float]:
        if not self.logps:
            return None
        import math
        return max(0.0, min(1.0, math.exp(sum(self.logps) / len(self.logps))))


def _eos_ids(model) -> set:
    """End-of-answer tokens: the model's EOS and, for chat models, the
    end-of-turn token if the tokenizer knows one."""
    ids = set()
    try:
        ids.add(int(model.token_eos()))
    except Exception:
        pass
    for marker in ("<|im_end|>", "<|eot_id|>", "<|end|>"):
        try:
            t = model.tokenize(marker.encode("utf-8"), add_bos=False, special=True)
            if len(t) == 1:
                ids.add(int(t[0]))
        except Exception:
            pass
    return ids


def confidence_from(resp: dict) -> Optional[float]:
    """Geometric-mean token probability from a llama.cpp response, or None.

    Chat responses carry `choices[0].logprobs.content[].logprob`; completion
    responses `choices[0].logprobs.token_logprobs`. Both are natural logs.
    """
    try:
        lp = (resp.get("choices") or [{}])[0].get("logprobs") or {}
        vals = None
        if isinstance(lp.get("content"), list):
            vals = [t.get("logprob") for t in lp["content"] if isinstance(t, dict)]
        elif isinstance(lp.get("token_logprobs"), list):
            vals = lp["token_logprobs"]
        vals = [float(v) for v in (vals or []) if v is not None]
        if not vals:
            return None
        import math
        return max(0.0, min(1.0, math.exp(sum(vals) / len(vals))))
    except Exception:
        return None


def spec_for(model_id: str, catalog: Optional[Dict[str, ModelSpec]] = None) -> Optional[ModelSpec]:
    cat = catalog if catalog is not None else load_catalog()
    return cat.get(model_id)
