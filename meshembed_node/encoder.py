"""Encoder: sentence-transformers with automatic device detection.

Preference order:
  CUDA (NVIDIA)  →  MPS (Apple Silicon)  →  CPU
"""
from __future__ import annotations

import hashlib
import logging
import os
import platform
import threading
import time
from pathlib import Path
from typing import Any, List, Optional, Tuple
import weakref

import numpy as np

log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Accelerator detection
# ---------------------------------------------------------------------------

def _detect_accelerator() -> tuple[str, str, int]:
    """Return (device, gpu_model_name, vram_free_mb).

    Verifies TWO things for CUDA: pynvml finds a GPU **and** torch can
    actually use it. Without the torch check, an out-of-date driver
    would cause `SentenceTransformer(device="cuda")` to silently fall
    back to CPU (or, worse, blow up with a stack trace in some cases).
    """
    # 1. CUDA (NVIDIA — Linux / Windows) — requires torch.cuda.is_available()
    try:
        import torch
        if torch.cuda.is_available():
            # torch can use CUDA. Try pynvml for the model name + VRAM,
            # but if pynvml is missing we still report cuda with VRAM=0.
            gpu_name = "NVIDIA GPU"
            vram = 0
            try:
                import pynvml
                pynvml.nvmlInit()
                handle = pynvml.nvmlDeviceGetHandleByIndex(0)
                gpu_name = pynvml.nvmlDeviceGetName(handle)
                if isinstance(gpu_name, bytes):
                    gpu_name = gpu_name.decode()
                info = pynvml.nvmlDeviceGetMemoryInfo(handle)
                vram = int(info.free / 1024 / 1024)
            except Exception:
                # Fall back to torch for the device name.
                try:
                    gpu_name = torch.cuda.get_device_name(0)
                except Exception:
                    pass
            log.info("Accelerator: CUDA — %s, free VRAM %d MB", gpu_name, vram)
            return "cuda", gpu_name, vram
        else:
            # torch sees CUDA but can't use it (driver too old, etc.).
            # Log the diagnosis and fall through to CPU.
            try:
                import pynvml
                pynvml.nvmlInit()
                handle = pynvml.nvmlDeviceGetHandleByIndex(0)
                name = pynvml.nvmlDeviceGetName(handle)
                if isinstance(name, bytes):
                    name = name.decode()
                log.warning(
                    "NVIDIA GPU detected (%s) but torch.cuda can't use it "
                    "— driver likely too old. Falling back to CPU.", name,
                )
            except Exception:
                pass
    except ImportError:
        log.warning("torch not installed; skipping CUDA detection")
    except Exception as exc:
        log.warning("CUDA detection error: %s", exc)

    # 2. MPS (Apple Silicon — macOS arm64)
    if platform.system() == "Darwin" and platform.machine() == "arm64":
        try:
            import torch
            if torch.backends.mps.is_available():
                import psutil
                # Unified memory: report available RAM as a VRAM proxy.
                vram = int(psutil.virtual_memory().available / 1024 / 1024)
                chip = _apple_chip_name()
                log.info("Accelerator: MPS — %s, free RAM %d MB", chip, vram)
                return "mps", chip, vram
        except Exception:
            pass

    # 3. CPU fallback.
    log.info("Accelerator: CPU — %s", _cpu_name())
    return "cpu", _cpu_name(), 0


def _cpu_name() -> str:
    """A CPU label a human can act on.

    This value lands in `nodes.gpu_model` -- the field really means "accelerator",
    and on a CPU-only node it is the CPU. It used to be
    `platform.processor() or platform.machine()`, and platform.processor() is
    EMPTY on most Linux builds, so the dashboard showed "x86_64" or "i386" for
    every CPU node. That is not wrong, it is just useless: the operator deciding
    whether a box is worth running cannot tell a Xeon from a Celeron.

    Best-effort per platform, falling back to the old behaviour rather than
    failing -- a node must never be blocked from reporting because it cannot name
    its own CPU.
    """
    import subprocess

    try:
        if platform.system() == "Linux":
            with open("/proc/cpuinfo", "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if line.lower().startswith("model name"):
                        name = line.split(":", 1)[1].strip()
                        if name:
                            return name
        elif platform.system() == "Darwin":
            out = subprocess.run(
                ["sysctl", "-n", "machdep.cpu.brand_string"],
                capture_output=True, text=True, timeout=5,
            )
            if out.returncode == 0 and out.stdout.strip():
                return out.stdout.strip()
        elif platform.system() == "Windows":
            # platform.processor() IS meaningful on Windows (it returns the
            # brand string), unlike on Linux where it is usually empty.
            if platform.processor().strip():
                return platform.processor().strip()
    except Exception:
        pass
    return platform.processor() or platform.machine() or "CPU"


def _apple_chip_name() -> str:
    """Read the Apple chip name via sysctl when available."""
    try:
        import subprocess
        out = subprocess.check_output(
            ["sysctl", "-n", "machdep.cpu.brand_string"],
            stderr=subprocess.DEVNULL,
            timeout=2,
        ).decode().strip()
        if out:
            return out
    except Exception:
        pass
    return f"Apple Silicon ({platform.machine()})"


_DEVICE, _GPU_MODEL, _VRAM_FREE_MB = _detect_accelerator()


# ---------------------------------------------------------------------------
# Inference precision (MESHEMBED_PRECISION: fp32 | fp16 | int8).
#
# MEASURED against the live fp32 canary references (ST 5.1.1, canary prompt):
#   fp16  -> cosine 0.999999 on bge-base / e5-large / MiniLM-L6.
#            Clears the 0.999 canary pass threshold with enormous margin, so it
#            needs NO per-precision reference vectors. Safe to enable.
#   int8  -> cosine 0.9226-0.9743. bge-base lands BELOW 0.95, i.e. the canary
#            FAIL band (beta +5.0). That is not a false positive: at ~0.92 the
#            embeddings are materially different, which is exactly the
#            "degraded/different model" signature the canary exists to catch.
#
# So int8 is gated behind an explicit override. Enabling it without
# per-precision canary references will get an HONEST node penalised, and the
# customer silently gets lower-fidelity vectors. It must become a visible tier
# with its own references + a retrieval-quality benchmark before general use.
# ---------------------------------------------------------------------------
def _is_cuda_oom(exc: Exception) -> bool:
    """CUDA memory-exhaustion in its several disguises. Message-based on
    purpose: torch.cuda.OutOfMemoryError only covers the first form, and cuBLAS
    failures surface as generic RuntimeErrors."""
    msg = str(exc)
    return (
        "CUDA out of memory" in msg
        or "CUBLAS_STATUS_NOT_INITIALIZED" in msg
        or "CUBLAS_STATUS_ALLOC_FAILED" in msg
        or "CUDA error: out of memory" in msg
    )


# 0.3.94 idle backoff (design DESIGN_IDLE_BACKOFF_0394 Rev 1): a load within IDLE_QUICK_S after an idle release is a quick
# return; the wait doubles up to IDLE_CAP_S; a later load resets it to the first wait (MESHEMBED_EMBED_IDLE_TTL_S).
IDLE_QUICK_S = 1800.0
IDLE_CAP_S = 3600.0


def embed_idle_ttl_s() -> float:
    """B2 (2026-12-23): seconds an unused embedding model stays resident before the node gives its memory back.
    The same 300 s as the generation side (llm.idle_ttl_s); MESHEMBED_EMBED_IDLE_TTL_S overrides it, 0 keeps it resident."""
    try:
        return float(os.environ.get("MESHEMBED_EMBED_IDLE_TTL_S", "300") or 0)
    except ValueError:
        return 300.0


def room_check_on() -> bool:
    """B1 switch (auditor-3 23:29:59Z): MESHEMBED_EMBED_ROOM_CHECK=0 turns the room question off entirely. Every model is
    then offered and loaded as before part B, with no memory reading at all. Default on."""
    return os.environ.get("MESHEMBED_EMBED_ROOM_CHECK", "1").strip() != "0"


# B1 (auditor-3 22:09:37Z, 22:23:11Z): the room rule. Need = the pinned files of the model times EMBED_RAM_FACTOR. Room =
# available memory (membudget: every system) minus the owner's reserve minus what a running split unit may still take,
# covers the need. EMBED_RAM_FACTOR = 1.0: measured on sentence-transformers 6.3.0 (the nodes' version), one model with
# 32-bit weights: 459 MiB added in memory (RssAnon 361.7 + RssFile 96.9) for files of about 470 MiB (factor 0.98, rounded
# up to 1.0). A model stored in 16-bit weights takes about twice its file once loaded: the factor for it is not measured.
EMBED_RAM_FACTOR = 1.0
SPLIT_UNITS = ("meshembed-di-stage", "meshembed-di-serve-coord", "meshembed-di-serve-probe")
_TLS = threading.local()                         # per worker thread: the load time of its last encode (c: load_ms)
_UNREAD = object()                               # B1: readings not read yet (None = read, and they failed)
MIB = 1024.0 * 1024.0


def last_encode_load_seconds() -> float:
    return float(getattr(_TLS, "load_s", 0.0) or 0.0)


def _dir_bytes(path) -> int:
    """The size of a verified model directory, taken once (the room rule reads it, never the files again)."""
    return sum(f.stat().st_size for f in Path(path).rglob("*") if f.is_file())


def embed_readings() -> Optional[Tuple[float, float, float]]:
    """(available MB, the owner's reserve MB, what a running split unit may still take MB), read ONCE per call. None when
    any of them cannot be read: no room, fail closed. Works on Linux, Windows and macOS (membudget)."""
    try:
        from .membudget import available_mb
        avail = float(available_mb())
    except Exception:
        return None
    try:
        from .llm import ram_reserve_gb
        reserve = float(ram_reserve_gb()) * 1024.0
    except Exception:
        return None
    try:
        from . import split_handoff
        split_on = split_handoff.split_running()
    except Exception:
        return None
    headroom = _split_headroom_mb() if split_on else 0.0
    if headroom is None:
        return None
    return avail, reserve, headroom


def _fmt_mb(value) -> str:
    """A MiB figure for a log line: one decimal, or None when it was not read."""
    return "None" if value is None else f"{float(value):.1f}"


# OWNER-MEM: our own loads are counted in own_load.py (shared with the batch runner and the serve plan)
from . import own_load as _own_load
_OWN_LOAD = _own_load._OWN_LOAD
_OWN_LOAD_LOCK = _own_load._OWN_LOAD_LOCK


def own_load_begin(now: Optional[float] = None) -> None:
    _own_load.begin(now)


def own_load_end() -> None:
    _own_load.end()


def own_load_pending(now: Optional[float] = None, max_s: float = 300.0) -> bool:
    """True while one of our loads runs and has run less than max_s (the count for level 2 begins when the load ends,
    or after five minutes, whichever is first)."""
    return _own_load.pending(now, max_s)


# OWNER-MEM (0.3.95): the owner's act says no room for any model while it lasts; the worker sets it (owner_memory_duty)
_OWNER_ROOM_GATE = lambda name=None: True


def set_owner_room_gate(fn) -> None:
    global _OWNER_ROOM_GATE
    _OWNER_ROOM_GATE = fn if fn is not None else (lambda name=None: True)


def embed_room_ok(name: str, readings=None, size_bytes=None) -> bool:
    """B1: is there room to hold `name` now? readings = (available, reserve, headroom) in MB; size_bytes = the verified
    size of the model's files. Anything missing is no room (fail closed)."""
    if readings is None or size_bytes is None or not EMBED_RAM_FACTOR:
        return False
    avail, reserve, headroom = readings
    need = size_bytes * EMBED_RAM_FACTOR / MIB
    return avail - reserve - headroom >= need


# EMBED-ROOM-FLAP (0.3.95; auditor-3, 12-26): a model that has dropped out comes back only with this margin on its need,
# so a list at the edge does not change at every poll. The first offer after a start has no margin; staying offered has none.
EMBED_ROOM_RETURN_MARGIN = 1.25


def embed_room_return_ok(readings, size_bytes) -> bool:
    """The room for a model coming BACK (it was offered before and dropped out): available minus the reserve minus the
    split headroom must cover its need times EMBED_ROOM_RETURN_MARGIN. Unknown readings or size: no room (fail closed)."""
    if readings is None or size_bytes is None or not EMBED_RAM_FACTOR:
        return False
    avail, reserve, headroom = readings
    need = size_bytes * EMBED_RAM_FACTOR / MIB * EMBED_ROOM_RETURN_MARGIN
    return avail - reserve - headroom >= need


def _split_headroom_mb() -> Optional[float]:
    """What the running split units may still take: MemoryMax minus MemoryCurrent, for each unit that runs. A unit whose
    limit or usage cannot be read, or that has no limit, gives None (no room while a split runs)."""
    import subprocess
    total = 0.0
    for unit in SPLIT_UNITS:
        try:
            out = subprocess.run(["systemctl", "show", "-p", "ActiveState", "-p", "MemoryMax", "-p", "MemoryCurrent",
                                  f"{unit}.service"], capture_output=True, text=True, timeout=10, check=False).stdout
        except (OSError, subprocess.SubprocessError):
            return None
        kv = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
        if kv.get("ActiveState") != "active":
            continue
        try:
            total += max(0.0, (int(kv["MemoryMax"]) - int(kv["MemoryCurrent"])) / (1024.0 * 1024.0))
        except (KeyError, ValueError):
            return None
    return total


def _malloc_trim() -> bool:
    """B3: ask glibc to hand the freed heap back to the OS. Linux only; elsewhere it is not done and says so."""
    import ctypes
    import sys
    if not sys.platform.startswith("linux"):
        return False
    try:
        return bool(ctypes.CDLL("libc.so.6").malloc_trim(0))
    except (OSError, AttributeError):
        return False


def _library_version() -> str:
    try:
        from importlib.metadata import version
        return version("sentence-transformers")
    except Exception:
        return "unknown"


def _drop_model(st) -> None:
    """B (auditor-3 22:17:52Z): sentence-transformers' model card points back at the model, and that pair stays alive after
    `del` and gc. Cutting the link lets the model, its network and its tokenizer be freed. Called before EVERY way a model
    is dropped (idle, split, LRU, out-of-memory, the owner's list). An encode does not use the card (checked in the library).
    Never fails: a model without a card is simply dropped."""
    card = getattr(st, "model_card_data", None)
    if card is not None:
        try:
            card.model = None
        except Exception:
            pass


def _free_accelerator_memory() -> None:
    """gc first (the model refs must actually die), then hand torch's reserved
    blocks back to the driver. Safe no-op on CPU/MPS or without torch."""
    import gc
    gc.collect()
    try:
        import torch
        if torch.cuda.is_available():
            torch.cuda.empty_cache()
    except Exception:
        pass


def encode_batch_size() -> int:
    """How many texts to push through the model at once.

    sentence-transformers defaults to 32, which is tuned for a laptop, not for a
    24 GB accelerator: on a GPU it leaves most of the card idle and pays the
    per-batch overhead ~16x more often than necessary. We pick a device-aware
    default and let the operator override with MESHEMBED_BATCH_SIZE.

    Conservative on purpose — batch size is bounded by VRAM, and an OOM mid-job
    fails a customer's subjob. Bigger wins come from measuring on real hardware,
    which is what the override is for.
    """
    raw = (os.environ.get("MESHEMBED_BATCH_SIZE", "") or "").strip()
    if raw:
        try:
            n = int(raw)
            if n > 0:
                return n
            log.warning("encoder.bad_batch_size %r — must be > 0; using auto", raw)
        except ValueError:
            log.warning("encoder.bad_batch_size %r — not an int; using auto", raw)
    if _DEVICE == "cuda":
        # Scale with free VRAM; these are deliberately safe rather than optimal.
        vram = _VRAM_FREE_MB or 0
        if vram >= 20000:
            return 128
        if vram >= 10000:
            return 64
        return 32
    if _DEVICE == "mps":
        return 32
    return 16  # CPU: smaller batches keep latency and RAM sane


_VALID_PRECISIONS = ("fp32", "fp16", "int8")


def configured_precision() -> str:
    """Effective precision, after safety gating. Always one of _VALID_PRECISIONS."""
    raw = (os.environ.get("MESHEMBED_PRECISION", "fp32") or "fp32").strip().lower()
    if raw not in _VALID_PRECISIONS:
        log.warning("encoder.bad_precision %r — falling back to fp32", raw)
        return "fp32"
    if raw == "fp16" and _DEVICE == "cpu":
        # torch CPU fp16 is emulated: slower than fp32 and with no memory win.
        # The whole point of fp16 is GPU, so don't silently degrade CPU nodes.
        log.warning("encoder.fp16_on_cpu_ignored — fp16 needs a GPU; using fp32")
        return "fp32"
    if raw == "int8" and os.environ.get("MESHEMBED_ALLOW_INT8", "0") != "1":
        log.warning(
            "encoder.int8_refused — int8 scores ~0.92-0.97 against the fp32 canary "
            "reference, which lands in the canary warn/FAIL bands and will PENALISE "
            "this node. Set MESHEMBED_ALLOW_INT8=1 only if the backend has "
            "per-precision references. Using fp32."
        )
        return "fp32"
    return raw


def _apply_precision(st_instance, model_name: str):
    """Cast/quantise a freshly loaded model per configured_precision(). Any failure
    leaves the model at fp32 — never break encoding over an optimisation."""
    precision = configured_precision()
    if precision == "fp32":
        return st_instance
    try:
        import torch
        if precision == "fp16":
            st_instance = st_instance.half()
        elif precision == "int8":
            st_instance[0].auto_model = torch.quantization.quantize_dynamic(
                st_instance[0].auto_model, {torch.nn.Linear}, dtype=torch.qint8
            )
        log.info("encoder.precision_applied model=%s precision=%s device=%s",
                 model_name, precision, _DEVICE)
    except Exception as exc:  # noqa: BLE001
        log.warning("encoder.precision_failed model=%s precision=%s exc=%s — staying fp32",
                    model_name, precision, exc)
    return st_instance

# Exported for worker.py
GPU_MODEL: str = _GPU_MODEL


def vram_free_mb() -> int:
    """Current free VRAM. CUDA: live nvml query. MPS / CPU: free RAM proxy."""
    if _DEVICE == "cuda":
        try:
            import pynvml
            handle = pynvml.nvmlDeviceGetHandleByIndex(0)
            info = pynvml.nvmlDeviceGetMemoryInfo(handle)
            return int(info.free / 1024 / 1024)
        except Exception:
            return 0
    if _DEVICE == "mps":
        import psutil
        return int(psutil.virtual_memory().available / 1024 / 1024)
    return 0


# ---------------------------------------------------------------------------
# sentence-transformers wrapper
# ---------------------------------------------------------------------------

try:
    from sentence_transformers import SentenceTransformer as _ST
    _HAVE_ST = True
except ImportError:
    _ST = None  # type: ignore
    _HAVE_ST = False


# B: the in-flight counter is guarded by a module lock, so an encoder built without its constructor still works.
_BUSY_LOCK = threading.Lock()


class Encoder:
    """Multimodel encoder with a bounded LRU cache.

    Hybrid lazy-load contract (multimodel expansion 2026-05-23):
      * The configured default model is loaded eagerly at __init__.
      * Additional models are lazy-loaded on first `encode(model_name=X)`
        call where X is not the default.
      * The RESIDENT cache holds at most `MESHEMBED_MODEL_CACHE_SIZE` entries
        (default 3), further capped on a GPU by free VRAM
        (`MESHEMBED_MODEL_VRAM_MB`); least-recently-used eviction. An operator
        allow-list larger than that budget stays fully ELIGIBLE (reported by
        installed_models, downloaded to disk) but only budget-many are held in
        VRAM at once -- so a big catalog cannot OOM a small card.
      * Each cached entry tracks (sentence_transformer, sha, last_used_at)
        so the worker can report per-model SHA + an installed_models list
        with usage timestamps.

    The public `model_name` / `model_sha` properties continue to mirror
    the *default* model so existing register / poll payloads keep working
    unchanged; the worker uses `encode(model_name=...)` to pick a
    per-assignment model when it differs from the default.
    """
    _busy = 0                                  # encodes in flight (B2: a model in use is never released)
    _last_encode_at = 0.0                      # monotonic time the last encode ended (B2)
    _release_pending = False                   # a release for a split that timed out: done when the last encode ends
    _idle_release_off = False                  # set when an idle release left a model alive (the self-check): no more idle releases
    _room_check = staticmethod(lambda name=None, readings=None, size_bytes=None: True)   # B1: the worker sets the real one


    def __init__(self, model_name: str, preload: bool = True) -> None:
        import os
        from collections import OrderedDict

        self.default_model_name = model_name
        # cache: model_name -> (st_instance, sha, last_used_ts)
        self._cache: "OrderedDict[str, Tuple[object, str, float]]" = OrderedDict()
        _configured = max(
            1, int(os.environ.get("MESHEMBED_MODEL_CACHE_SIZE", "3") or "3"),
        )
        # VRAM-budget the RESIDENT cache on a GPU: holding every assigned model
        # resident is what OOMs a small card (the 16-model catalog on an 8 GB
        # M60). Cap the LRU at what free VRAM can hold; eligibility to SERVE a
        # model (installed_models / the operator allow-list) is tracked
        # separately, so bounding residency does not stop the backend routing
        # any assigned model -- it just lazy-loads on demand. CPU keeps the
        # configured size (system RAM is the constraint there, not VRAM).
        if _DEVICE == "cuda":
            _budget = _vram_budget_models(vram_free_mb())
            self._cache_size = max(1, min(_configured, _budget))
            if self._cache_size < _configured:
                log.info(
                    "encoder.vram_budget resident cache capped %d -> %d (free VRAM %d MB)",
                    _configured, self._cache_size, vram_free_mb(),
                )
        else:
            self._cache_size = _configured
        # Operator allow-list as an ordered list (eligibility, reported by
        # installed_models even when a model is evicted from VRAM), and a disk
        # sha per known model so we can report an evicted model's sha.
        self._served: Optional[List[str]] = None
        self._pin_ids_cache: Optional[frozenset] = None     # NODE-EP5: the pin table's ids, read once
        self._sha_by_model: dict = {}
        # Guards _cache against concurrent access: the worker preloads the
        # default model on a background thread (so registration/polling isn't
        # blocked by the first model download) while the poll loop reads
        # installed_models() and encode() may run concurrently.
        self._lock = threading.RLock()
        # Operator "field of play": when non-None, the node serves ONLY these
        # model_ids -- preload them, evict others, refuse lazy-loads outside the
        # set. None = serve default + lazy-load any (the historical behaviour).
        self._pinned: Optional[set] = None
        # B (2026-12-23): _busy counts encodes in flight; _last_encode_at is when the last one ended (monotonic seconds).
        self._busy = 0
        self._last_encode_at = time.monotonic()
        # 0.3.94 backoff: the current wait (None = the first wait) and the monotonic time of the last IDLE release
        self._idle_wait_s = None
        self._last_idle_release = None
        # B4: one lock per model name while it loads, so two requests for the same model load it once.
        self._load_guards: dict = {}
        # B1: "is there room for the models now?" (a split stage running = no). Default: always room.
        self._room_check = lambda name=None, readings=None, size_bytes=None: True
        # B1 (auditor-3 22:23:11Z): the verified size of each model's files, taken once when they are verified
        self._size_by_model: dict = {}

        # preload=True keeps the old eager behaviour (used by tests / direct
        # callers). The daemon passes preload=False and loads the default model
        # on a background thread via ensure_default_loaded() so a multi-hundred-
        # MB first-boot download doesn't keep the node from registering/polling.
        if preload:
            self._ensure_loaded(model_name, eager=True)

    def ensure_default_loaded(self) -> None:
        """Blocking load of the default model. Safe to call from a background
        thread; once it completes, installed_models() includes the default and
        the next poll reports it so the backend starts routing work."""
        try:
            # B4 (auditor-3 21:57:00Z, change c): the start loads NOTHING. The files are verified on disk and the sha
            # is known, so the node can offer the model; the first request loads it.
            self._ensure_on_disk(self.default_model_name)
        except Exception as exc:  # never let the preload thread crash silently
            log.warning("encoder.preload_failed model=%s exc=%s",
                        self.default_model_name, exc)

    def set_served_models(self, model_ids: Optional[List[str]]) -> None:
        """Apply the operator's model allow-list (the 'field of play'). When
        non-empty the node serves ONLY these model_ids and refuses lazy-loads
        outside the set. ELIGIBILITY (what installed_models() reports, so the
        scheduler routes it) covers the WHOLE set and is downloaded to disk;
        RESIDENCY (what's held in VRAM) stays bounded by the VRAM-budgeted LRU,
        so a large allow-list no longer OOMs a small GPU -- evicted models
        lazy-load on demand. Empty/None lifts the restriction (default +
        lazy-load any).

        Safe to call repeatedly from a background thread; a no-op when the set
        is unchanged. Downloads + VRAM warmup happen OUTSIDE the lock."""
        desired = [m for m in (model_ids or []) if m]
        with self._lock:
            if not desired:
                if self._pinned is not None:
                    self._pinned = None
                    self._served = None
                    log.info("encoder.field_of_play_cleared -> default + lazy-load")
                return
            new_set = set(desired)
            unchanged = self._pinned == new_set
            self._pinned = new_set
            self._served = list(desired)
            # Residency stays VRAM-budgeted -- do NOT bump _cache_size to
            # len(desired). Holding every assigned model resident is exactly what
            # OOMs a small GPU (16 models on an 8 GB M60). The LRU bounds
            # residency; _served + _sha_by_model keep the whole allow-list
            # ELIGIBLE in installed_models(), so the backend still routes any of
            # them -- an evicted one just lazy-loads on its next job.
            for name in [k for k in list(self._cache) if k not in new_set]:
                _drop_model(self._cache[name][0])
                del self._cache[name]
        if unchanged:
            return
        log.info("encoder.field_of_play set=%s (resident cap %d)", sorted(new_set), self._cache_size)
        # Make every served model SERVEABLE (downloaded to disk + sha known)
        # WITHOUT loading it into VRAM, then warm at most _cache_size into VRAM;
        # the rest load lazily on first use. Runs outside the lock (slow I/O).
        for name in desired:
            # One unresolvable id must not abort the loop: every name after it
            # would be left without a sha. Guarded per name, like the warm
            # loop below.
            try:
                self._ensure_on_disk(name)
            except Exception as exc:
                log.warning("encoder.field_of_play.not_on_disk model=%s exc=%s", name, exc)

    # ---- backward-compatible accessors -------------------------------
    @property
    def model_name(self) -> str:
        return self.default_model_name

    @property
    def _model(self):
        """Legacy attribute — returns the default model's ST instance or
        None if it never loaded. Existing code paths that read
        `encoder._model is not None` keep working."""
        entry = self._cache.get(self.default_model_name)
        return entry[0] if entry else None

    @property
    def model_sha(self) -> str:
        entry = self._cache.get(self.default_model_name)
        return entry[1] if entry else ""

    # ---- public API ---------------------------------------------------
    def _pin_ids(self) -> frozenset:
        """The embedding ids this node's signed pin table can load (embed_pins.load_table, read once). An unreadable
        table gives none: the pinned loader could load nothing without it, so nothing is advertised (fail closed)."""
        if self._pin_ids_cache is None:
            from .embed_pins import load_table
            self._pin_ids_cache = frozenset(load_table())
        return self._pin_ids_cache

    def installed_models(self) -> List[dict]:
        """Snapshot for the daemon's /get_job + /nodes/register payload.

        When an operator allow-list is set, report the WHOLE set (eligibility),
        not just what is resident in VRAM -- otherwise the VRAM-budgeted LRU
        evicting a model would stop the backend routing it. sha comes from the
        resident entry when loaded, else from the disk sha map. Unpinned nodes
        report their cache contents as before."""
        with self._lock:
            resident = {n: (sha, lu) for n, (_st, sha, lu) in self._cache.items()}
            served = list(self._served) if self._served is not None else None
            sha_map = dict(self._sha_by_model)
        readings = None
        if room_check_on() and any(n not in resident for n in (served if served is not None else list(sha_map))):
            readings = embed_readings()                 # read ONCE for this poll (B1, auditor-3 22:23:11Z)
        if served is not None:
            out = []
            # NODE-EP5 (auditor EP-5 2026-11-09T08:09:43Z): an owner-ticked id the signed pin table cannot load is NOT
            # advertised, so the backend never routes it or canaries it here. The allow-list itself is untouched (an
            # empty advertised set must not lift the owner's restriction).
            pins = self._pin_ids()
            for name in served:
                if name not in pins:
                    continue
                if name in resident:
                    sha, last_used = resident[name]
                else:
                    sha, last_used = sha_map.get(name, ""), 0.0
                out.append({"model_id": name, "sha": sha or "", "last_used_at": last_used})
            # B1: a model without room is not offered on this poll; they come back when there is room. No new code.
            return self._offer_with_room(out, readings)
        out = [
            {"model_id": name, "sha": sha or "", "last_used_at": last_used}
            for name, (sha, last_used) in resident.items()
        ]
        # 4a (auditor-3 21:57:00Z): a model released for idleness stays OFFERED: its sha is verified on disk and
        # known in sha_map, so the backend keeps routing it and the next request loads it again.
        seen = {o["model_id"] for o in out}
        for name, sha in sha_map.items():
            if name not in seen and sha:
                out.append({"model_id": name, "sha": sha, "last_used_at": 0.0})
        return self._offer_with_room(out, readings)

    def _offer_with_room(self, out: List[dict], readings) -> List[dict]:
        """B1: the models with room. The log says when the set CHANGES, not at every poll: one line when a sized model
        loses room (each one with its own need), one when an offered model has room again. A model whose size is not
        known yet (being verified) is not offered and is not logged: that is not a memory question. Switch off: nothing."""
        if not _OWNER_ROOM_GATE(None):              # OWNER-MEM level 1 (auditor-3 17:55:14Z): nothing is offered while the act lasts
            return []
        if not room_check_on():
            return out
        prev = getattr(self, "_offered_prev", frozenset())
        ever = getattr(self, "_ever_offered", frozenset())
        sizes0 = getattr(self, "_size_by_model", {})

        def _has_room(o):
            name = o["model_id"]
            # EMBED-ROOM-FLAP: a model that dropped out and comes back needs the return margin; the rest use the room as is
            if name in prev or name not in ever or name in getattr(self, "_cache", {}) or readings is None:
                return self.room(name, readings)
            return embed_room_return_ok(readings, sizes0.get(name))

        offered = [o for o in out if _has_room(o)]
        offered_ids = {o["model_id"] for o in offered}
        if readings is not None:                 # a failed reading is not a drop-out: the state is written only from a real reading
            self._offered_prev = frozenset(offered_ids)
            self._ever_offered = frozenset(ever | offered_ids)
        sizes = getattr(self, "_size_by_model", {})
        resident = getattr(self, "_cache", {})
        sized_missing = {
            o["model_id"] for o in out
            if (o["model_id"] in sizes or o["model_id"] in resident) and o["model_id"] not in offered_ids
        }
        # the change log keeps every sized model without room (as before); the backoff's set keeps only those that would
        # fit once the loaded models are gone (0.3.94: a model that never fits does not switch the longer wait off)
        before = getattr(self, "_room_logged", frozenset())
        new = sorted(sized_missing - before)
        back = sorted(n for n in offered_ids if n in before)      # only models still on the list and offered now
        self._room_logged = frozenset(sized_missing)
        self._room_missing = frozenset(n for n in sized_missing if self._would_fit(n, readings))
        if new:
            avail, reserve, headroom = readings if readings is not None else (None, None, None)
            per_model = ",".join(
                f"{n}:{_fmt_mb(sizes.get(n, 0) * EMBED_RAM_FACTOR / MIB)}" for n in new
            )
            log.warning(
                "encoder.no_room models=%s available_mb=%s reserve_mb=%s split_mb=%s",
                per_model, _fmt_mb(avail), _fmt_mb(reserve), _fmt_mb(headroom),
            )
        if back:
            log.warning("encoder.room_again models=%s", ",".join(back))
        return offered

    def encode(
        self,
        texts: List[str],
        model_name: Optional[str] = None,
    ) -> Tuple[List[List[float]], float, str]:
        """Return (embeddings, gpu_seconds, model_sha_used).

        `model_name` overrides the default. If the model isn't in the
        cache, we attempt to load it (lazy). If load fails (out of disk,
        HF Hub unreachable, etc.) we fall back to the deterministic
        hash-embed for the *default* model so the daemon doesn't crash
        mid-job -- but the model_sha_used field will be empty so the
        backend can reject the result in strict-sha mode.
        """
        name = model_name or self.default_model_name
        with _BUSY_LOCK:
            self._busy += 1
        try:
            return self._encode_one(name, texts)
        finally:
            with _BUSY_LOCK:
                self._busy -= 1
            self._last_encode_at = time.monotonic()
            if self._release_pending and not self._busy:
                self.release_for_split(wait_s=0.0)

    def _encode_one(self, name: str, texts: List[str]) -> Tuple[List[List[float]], float, str]:
        # B1: no room for a model that is not resident: it is not loaded now; the item fails with its cause named.
        _TLS.load_s = 0.0
        test_hash = os.environ.get("MESHEMBED_TEST_HASH_EMBED") == "1"
        pinned = getattr(self, "_pinned", None)
        outside_list = pinned is not None and name not in pinned
        if _HAVE_ST and not test_hash and not outside_list:
            # A model outside the owner's list is refused BEFORE any download (auditor-3 22:29:00Z): the refusal in
            # _load_unlocked stands. Otherwise a model not verified yet is verified first (22:26:29Z), then room is asked.
            if name not in getattr(self, "_size_by_model", {}):
                try:
                    self._ensure_on_disk(name)
                except Exception:
                    pass
            if name in getattr(self, "_size_by_model", {}) or name in getattr(self, "_cache", {}):
                if not self.room(name):
                    self.release_for_room(own=1, name=name)   # 0.3.94 (b): idle models past the first wait go first; own count 1
                    if not self.room(name):
                        raise RuntimeError(f"embedding_no_room:{name}")
            # else: its size cannot be known; the load below goes on, and that load can only verify the same files

        t_load = time.perf_counter()
        st_instance, sha = self._get_or_load(name)
        _TLS.load_s = time.perf_counter() - t_load          # c: the load time, for load_ms
        # 4b (auditor-3 21:57:00Z): the clock starts AFTER the load, so a load does not enter the encode time.
        t0 = time.perf_counter()
        if st_instance is not None:
            try:
                vecs = st_instance.encode(
                    texts, normalize_embeddings=True, batch_size=encode_batch_size(),
                )
            except Exception as exc:  # noqa: BLE001
                # CUDA-OOM RECOVERY (2026-08-16, Tesla M60). The LRU cache holds
                # up to MESHEMBED_MODEL_CACHE_SIZE models resident on the GPU;
                # on an 8 GB card three models leave ~nothing free, and the next
                # encode dies — either "CUDA out of memory" outright, or as
                # CUBLAS_STATUS_NOT_INITIALIZED (cublasCreate cannot even
                # allocate its workspace). Failing the customer's subjob while
                # sitting on gigabytes of EVICTABLE idle models is absurd: drop
                # every cached model except the active one, return the VRAM,
                # and retry once. A second failure is a real error and raises.
                if not _is_cuda_oom(exc):
                    raise
                log.warning(
                    "encoder.cuda_oom model=%s — evicting idle models and retrying"
                    " once (%s)", name, str(exc).splitlines()[0][:160],
                )
                self._evict_all_except(name)
                vecs = st_instance.encode(
                    texts, normalize_embeddings=True, batch_size=encode_batch_size(),
                )
            embeddings = np.asarray(vecs, dtype=np.float32).tolist()
        elif os.environ.get("MESHEMBED_TEST_HASH_EMBED") == "1":
            # TEST-ONLY: deterministic noise for unit tests that run without a model.
            # Never set on a real node: the backend refuses these (no sha) and, sealed,
            # they would be invisible to it (auditor, E2E-V release blocker).
            embeddings = [self._hash_embed(t) for t in texts]
            sha = ""
        else:
            # The model could not be loaded (most often CUDA out-of-memory on a shared
            # card). Fail the item and say why -- never answer with invented vectors.
            # The backend retries it elsewhere and pauses this model on this node
            # (A3), and the operator sees the pause in the node drawer.
            raise RuntimeError(f"model_load_failed:{name}")
        elapsed = time.perf_counter() - t0
        return embeddings, round(elapsed, 3), sha

    def _evict_all_except(self, keep: str) -> None:
        """Drop every cached model but `keep`, then return freed VRAM to CUDA.

        Deleting the python refs alone is not enough: torch's caching allocator
        keeps the blocks reserved until empty_cache(), which is exactly the
        'reserved by PyTorch but unallocated' memory the OOM messages point at.
        """
        with self._lock:
            evicted = [n for n in list(self._cache) if n != keep]
            for n in evicted:
                _drop_model(self._cache[n][0])
                del self._cache[n]
        if evicted:
            log.warning("encoder.oom_evict models=%s", ",".join(evicted))
        _free_accelerator_memory()

    # ---- B: room, idle release, release for a split -------------------
    def set_room_check(self, fn) -> None:
        """B1: install the room predicate (True = there is room for the models; a split stage running = False)."""
        self._room_check = fn

    def room(self, name: Optional[str] = None, readings=_UNREAD) -> bool:
        """B1: is there room for `name` (None = any model)? A model already in memory needs nothing and is always offered.
        `readings` is read once per poll by installed_models; a single model reads them here. Anything unreadable: no room."""
        if name is not None:                        # a model already loaded is used for the piece in hand (auditor-3 17:55:14Z)
            try:
                with self._lock:
                    if name in self._cache:
                        return True
            except AttributeError:                  # a bare encoder (no constructor): nothing is resident
                pass
        if not _OWNER_ROOM_GATE(name):              # OWNER-MEM level 1: no NEW model while the act lasts, before the switch
            return False
        if not room_check_on():                     # MESHEMBED_EMBED_ROOM_CHECK=0: no room question, no memory reading
            return True
        if name is not None:
            try:
                with self._lock:
                    if name in self._cache:
                        return True
            except AttributeError:                  # a bare encoder (no constructor): nothing is resident
                pass
        try:
            if readings is _UNREAD:
                readings = embed_readings() if name is not None else None
            size = getattr(self, "_size_by_model", {}).get(name) if name is not None else None
            return bool(self._room_check(name, readings, size))
        except Exception:
            return False

    def _release_models(self, names: List[str], reason: str, refs: List[Any], detail: str = "") -> List[str]:
        """Give the models' memory back: gc, the accelerator release, and the heap trim (B3). The sha stays known.
        Self-check (auditor-3 22:19:41Z): a model still alive after the release is one WARNING with the library version;
        an idle release then stops for the rest of this process (a model is loaded again at the next request as always)."""
        _free_accelerator_memory()
        trimmed = _malloc_trim()
        log.info("encoder.released reason=%s models=%s heap_trim=%s%s", reason, ",".join(names), trimmed,
                 (" " + detail) if detail else "")
        alive = [n for n, r in zip(names, refs) if r() is not None]
        if alive:
            log.warning("encoder.release_failed reason=%s models=%s library=%s",
                        reason, ",".join(alive), _library_version())
            if reason == "idle":
                self._idle_release_off = True
        return alive

    def release_unused(self, reason: str) -> bool:
        """OWNER-MEM (0.3.95 step 2): give back every resident model that is not in use right now, for an owner's act. The
        same release as the idle one (gc, the accelerator release, the heap trim, the self-check), without the idle wait; the
        sha stays known, so the models are still offered and load again at the next request. Never waits for a busy encoder."""
        if not self._lock.acquire(blocking=False):
            return False
        try:
            if not self._cache or self._busy:
                return False
            names = list(self._cache)
            refs = [weakref.ref(entry[0]) for entry in self._cache.values()]
            for entry in self._cache.values():
                _drop_model(entry[0])
            entry = None                                   # no local may keep the last model alive
            self._cache.clear()
        finally:
            self._lock.release()
        self._release_models(names, reason, refs, detail="")
        return True

    def release_idle(self, now: Optional[float] = None, ttl: Optional[float] = None) -> bool:
        """B2: drop every resident model after `ttl` seconds with no encode and none in flight. Never waits for the
        lock: a busy encoder is skipped and the next poll tries again. Returns True when it released something.
        Off for the rest of the process once a release has failed its self-check (see _release_models)."""
        base = embed_idle_ttl_s()
        backoff = ttl is None
        ttl = self._idle_wait() if backoff else ttl
        short = None
        # 0.3.94: a longer wait gives way when memory is unreadable, under the owner's reserve, or a listed model has no room
        # (read only when a model is loaded and the wait is longer than the first one).
        if backoff and self._cache and self._idle_wait_s is not None:
            r = embed_readings()
            if r is None:
                short = "unreadable"
            elif r[0] < r[1]:
                short = "reserve"
            elif getattr(self, "_room_missing", frozenset()):
                short = "room"
            if short is not None:
                ttl = base
        if ttl <= 0 or base <= 0 or self._idle_release_off:
            return False
        t = time.monotonic() if now is None else now
        if not self._lock.acquire(blocking=False):
            return False
        try:
            if not self._cache or self._busy or t - self._last_encode_at < ttl:
                return False
            names = list(self._cache)
            refs = [weakref.ref(entry[0]) for entry in self._cache.values()]
            for entry in self._cache.values():
                _drop_model(entry[0])
            entry = None                                  # no local may keep the last model alive
            self._cache.clear()
            self._last_idle_release = t                   # inside the lock: a load that follows sees the marker
        finally:
            self._lock.release()
        detail = f"wait_s={int(ttl)}" + (f" short={short}" if short else "")
        self._release_models(names, "idle", refs, detail=detail)
        return True

    def _would_fit(self, name: str, readings) -> bool:
        """0.3.94: a model with no room now counts as missing for the backoff only when it WOULD have room once the loaded
        models are gone: available + what the loaded models take - reserve - split headroom >= its need. A model that never
        fits (too large for this machine) does not switch the longer wait off."""
        if readings is None:
            return False
        avail, reserve, headroom = readings
        size = getattr(self, "_size_by_model", {}).get(name)
        if not size:
            return False
        lock = getattr(self, "_lock", None)
        if lock is not None:
            with lock:
                names = list(self._cache)
        else:
            names = list(getattr(self, "_cache", {}))
        loaded = sum(getattr(self, "_size_by_model", {}).get(n, 0) for n in names)
        need = size * EMBED_RAM_FACTOR / MIB
        return avail + loaded * EMBED_RAM_FACTOR / MIB - reserve - headroom >= need

    def release_for_room(self, now: Optional[float] = None, own: int = 0, name: Optional[str] = None) -> bool:
        """0.3.94 (b): another load finds no room. The idle models past the FIRST wait go first. This is a memory release,
        not an idle one: its reason is 'room' and it does not start a quick return. Skipped while a request is in flight."""
        base = embed_idle_ttl_s()
        if base <= 0 or self._idle_release_off:
            return False
        if name is not None and not self._would_fit(name, embed_readings()):
            return False                                  # freeing the idle models would not make room for this one either
        t = time.monotonic() if now is None else now
        if not self._lock.acquire(blocking=False):
            return False
        try:
            if not self._cache or self._busy > own or t - self._last_encode_at <= base:
                return False
            names = list(self._cache)
            refs = [weakref.ref(entry[0]) for entry in self._cache.values()]
            for entry in self._cache.values():
                _drop_model(entry[0])
            entry = None
            self._cache.clear()
        finally:
            self._lock.release()
        self._release_models(names, "room", refs)
        return True

    def _idle_wait(self) -> float:
        """0.3.94: the idle wait in force now. The first wait (MESHEMBED_EMBED_IDLE_TTL_S) unless a quick return has doubled
        it; a first wait above the cap wins over the cap."""
        base = embed_idle_ttl_s()
        return base if self._idle_wait_s is None else self._idle_wait_s

    def _backoff_note_load(self, t: float) -> None:
        """0.3.94: called at every load. A load within IDLE_QUICK_S after an idle release doubles the wait (up to the cap);
        a later load resets it. Only an idle release counts: the caller sets _last_idle_release for those alone."""
        if self._last_idle_release is None:
            return
        base = embed_idle_ttl_s()
        quick = (t - self._last_idle_release) <= IDLE_QUICK_S
        if quick:
            cur = self._idle_wait_s if self._idle_wait_s is not None else base
            self._idle_wait_s = max(base, min(2.0 * cur, IDLE_CAP_S))
        else:
            self._idle_wait_s = None
        self._last_idle_release = None
        log.info("encoder.idle_wait quick=%s wait_s=%.0f", quick, self._idle_wait_s if self._idle_wait_s is not None else base)

    def release_for_split(self, wait_s: float = 10.0) -> List[str]:
        """B1/4d: before the daemon hands a split plan to the launcher, wait (bounded) for encodes in flight, then drop
        every resident model. Returns the names released (empty when the wait ran out: nothing is released then)."""
        deadline = time.monotonic() + wait_s
        while True:
            with self._lock:
                if not self._busy:
                    names = list(self._cache)
                    refs = [weakref.ref(entry[0]) for entry in self._cache.values()]
                    for entry in self._cache.values():
                        _drop_model(entry[0])
                    entry = None
                    self._cache.clear()
                    break
            if time.monotonic() >= deadline:
                self._release_pending = True
                log.warning("encoder.release_for_split: encodes still in flight after %.0f s; release pending", wait_s)
                return []
            time.sleep(0.05)
        self._release_pending = False
        if names:
            self._release_models(names, "split", refs)
        return names

    # ---- cache internals ---------------------------------------------
    def _get_or_load(self, name: str) -> Tuple[Optional[object], str]:
        with self._lock:
            if name in self._cache:
                st_instance, sha, _ = self._cache[name]
                # Touch LRU position + bump last_used_at.
                self._cache.move_to_end(name)
                self._cache[name] = (st_instance, sha, time.time())
                return st_instance, sha
        # Cache miss -> lazy load (handles its own locking + slow download).
        return self._ensure_loaded(name, eager=False)

    def _ensure_loaded(
        self, name: str, eager: bool,
    ) -> Tuple[Optional[object], str]:
        """B4: a second request for a model that is already loading waits for the first load, then takes its result."""
        with self._lock:
            if name in self._cache:
                st_instance, sha, _ = self._cache[name]
                return st_instance, sha
            guard = self.__dict__.setdefault("_load_guards", {}).setdefault(name, threading.Lock())   # a bare encoder too
        with guard:
            # The first request in holds the guard and loads; a second one that waited finds the model cached and takes it.
            with self._lock:
                if name in self._cache:
                    st_instance, sha, _ = self._cache[name]
                    return st_instance, sha
            return self._load_unlocked(name, eager)

    def _load_unlocked(
        self, name: str, eager: bool,
    ) -> Tuple[Optional[object], str]:
        # Fast path: already cached (held briefly under the lock).
        with self._lock:
            if name in self._cache:
                st_instance, sha, _ = self._cache[name]
                return st_instance, sha
            # Operator field-of-play: refuse any model outside the allow-list so
            # the node never serves a model the operator didn't sanction. (Set
            # members are loaded before this gate via set_served_models.)
            if self._pinned is not None and name not in self._pinned:
                log.info("encoder.field_of_play.refuse model=%s (not in operator allow-list)", name)
                return None, ""
        if not _HAVE_ST:
            return None, ""
        log.info(
            "encoder.lazy_load model=%s device=%s (cache_size=%d/%d eager=%s)",
            name, _DEVICE, len(self._cache), self._cache_size, eager,
        )
        # Load OUTSIDE the lock: this can download hundreds of MB and take
        # minutes, and we must not block installed_models()/encode() readers
        # (especially the background preload thread) for that whole window.
        # HF-SQUAT (auditor HIGH 2026-11-08T17:20:37Z): ONLY the files of the signed pin table, verified BEFORE any
        # load; the loader reads a private directory holding exactly them, offline, with no remote code.
        from .embed_pins import PinError, prepare
        try:
            local_dir = prepare(name)
            self._record_size(name, local_dir)                          # the size, taken once (B1)
        except PinError as exc:
            log.warning("encoder.pin_refused %s", exc)
            return None, ""
        except Exception as exc:                       # network / hub errors: not loadable now, never unverified
            log.warning("encoder.pin_prepare_failed model=%s exc=%s", name, type(exc).__name__)
            return None, ""
        own_load_begin()                          # OWNER-MEM: our own load is not the owner's need (auditor-3 18:35:58Z)
        try:
            st_instance = _ST(local_dir, device=_DEVICE, local_files_only=True, trust_remote_code=False)
            st_instance = _apply_precision(st_instance, name)
        except Exception as exc:
            log.warning(
                "encoder.lazy_load_failed model=%s exc=%s — keeping cache as-is",
                name, exc,
            )
            return None, ""
        finally:
            own_load_end()                        # one end, on every path (auditor-3 20:32:08Z, point 4)
        try:
            sha = _compute_model_sha(st_instance, name)
        except Exception:
            sha = ""
        with self._lock:
            # Another thread may have loaded the same model while we were
            # downloading; if so, keep theirs and discard ours.
            if name in self._cache:
                cached_st, cached_sha, _ = self._cache[name]
                return cached_st, cached_sha
            # Evict LRU if at capacity.
            _any_evicted = False
            while len(self._cache) >= self._cache_size:
                evicted, evicted_entry = self._cache.popitem(last=False)
                _drop_model(evicted_entry[0])
                evicted_entry = None
                _any_evicted = True
                log.info("encoder.evict_lru model=%s", evicted)
            self._backoff_note_load(time.monotonic())
            self._cache[name] = (st_instance, sha, time.time())
            # Remember the sha so installed_models() can still report this model
            # after the LRU later evicts it from VRAM.
            if sha:
                self._sha_by_model[name] = sha
        if _any_evicted:
            # Eviction only dropped the python refs; without this the blocks
            # stay 'reserved by PyTorch' and the VRAM never comes back.
            _free_accelerator_memory()
        log.info(
            "encoder.lazy_load_ok model=%s sha=%s",
            name, sha[:16] + "..." if sha else "(none)",
        )
        return st_instance, sha

    def _record_size(self, name: str, local_dir) -> None:
        """B1: the verified size of a model's files, kept once. A bare encoder (no constructor) gets the dictionary here;
        a failure to size the files never fails the load."""
        try:
            self.__dict__.setdefault("_size_by_model", {})[name] = _dir_bytes(local_dir)
        except Exception:
            pass

    def _ensure_on_disk(self, name: str) -> None:
        """Download a served model's PINNED files and verify them (embed_pins.prepare), WITHOUT loading it into
        VRAM. This is what makes an evicted-but-eligible model routable: installed_models() can report it, and
        encode() can lazy-load it fast on demand. No-op once the sha is known (verified in THIS process)."""
        with self._lock:
            if self._sha_by_model.get(name):
                return
        if not _HAVE_ST:
            return
        from .embed_pins import PinError, prepare, weights_sha
        try:
            local_dir = prepare(name)                      # HF-SQUAT: download by pin + verify, no load
            self._record_size(name, local_dir)                          # the size, taken once (B1)
        except PinError as exc:
            log.warning("encoder.pin_refused %s", exc)
            return
        except Exception as exc:
            log.warning("encoder.predownload_failed model=%s exc=%s", name, type(exc).__name__)
            return
        sha = weights_sha(name)
        if sha:
            with self._lock:
                self._sha_by_model[name] = sha
            log.info("encoder.on_disk model=%s sha=%s", name, sha[:16])

    @staticmethod
    def _hash_embed(text: str, size: int = 128) -> List[float]:
        digest = hashlib.sha256(text.encode()).digest()
        seed = int.from_bytes(digest[:8], "big")
        rng = np.random.default_rng(seed)
        vec = rng.normal(0, 1, size).astype(np.float32)
        norm = float(np.linalg.norm(vec)) or 1.0
        return (vec / norm).tolist()


def _compute_model_sha(model: object, model_name: str) -> str:
    """sha256 of the model's checkpoint file (model.safetensors etc).

    The backend uses this to verify that the daemon is running the same
    bytes registered in `supported_models`. We hash whichever weight file
    sentence-transformers loaded -- preferring safetensors over pytorch_model.bin
    because the format is reproducible across torch versions.

    Returns "" on any failure (missing file, permission error, etc.).
    The daemon stays functional with an empty sha -- it just won't
    receive work from a backend running in strict-sha mode.
    """
    import os
    try:
        # sentence-transformers exposes the local cache path via the
        # _first_module() (a Transformer that wraps a HF AutoModel).
        # Different ST versions expose this slightly differently; try a
        # few well-known attribute paths and bail to "" otherwise.
        local_dir = None
        try:
            first = model._first_module()             # type: ignore[attr-defined]
            local_dir = getattr(first.auto_model, "name_or_path", None)
        except Exception:
            pass
        if not local_dir or not os.path.isdir(local_dir):
            # `name_or_path` is the HF *model id* (e.g. "intfloat/multilingual-
            # e5-small") for anything loaded from the hub -- i.e. every catalog
            # model -- so it is never a directory and this function used to
            # return "" 100% of the time. That silently made model_sha
            # verification inert everywhere: no daemon ever reported a sha, so
            # the backend had nothing to check (ROGUE_LAB FINDING 6).
            #
            # Resolve the real snapshot directory out of the HF cache instead.
            # local_files_only=True means this NEVER downloads -- if the model
            # is not cached we simply fall through and return "" as before.
            # HF-SQUAT: models load ONLY from the verified pinned directory (embed_pins.prepare), whose path is
            # name_or_path above; there is no second lookup in the HF cache (P-7).
            local_dir = model_name if os.path.isdir(model_name) else None
        if not local_dir or not os.path.isdir(local_dir):
            return ""

        return _sha_of_snapshot_dir(local_dir)
    except Exception as exc:
        log.warning("model_sha.compute_failed model=%s err=%s", model_name, exc)
        return ""


def _sha_of_snapshot_dir(local_dir: str) -> str:
    """sha256 of the checkpoint file inside an HF snapshot dir. Prefers
    safetensors; for sharded variants hashes the _index.json sentinel (good
    enough for 'did the bytes change'). "" if no candidate file is present."""
    import os
    candidates = [
        "model.safetensors",
        "pytorch_model.bin",
        "model.safetensors.index.json",
        "pytorch_model.bin.index.json",
    ]
    for fname in candidates:
        path = os.path.join(local_dir, fname)
        if os.path.isfile(path):
            h = hashlib.sha256()
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
            return h.hexdigest()
    return ""


def _vram_budget_models(free_mb: int) -> int:
    """How many models can safely stay RESIDENT given free VRAM. Conservative:
    each resident model costs its weights plus torch workspace. Tunable via
    MESHEMBED_MODEL_VRAM_MB (default 2000). Returns >=1 always -- the reactive
    OOM-evict in encode() is the floor if even one model is too big."""
    import os
    try:
        per = max(256, int(os.environ.get("MESHEMBED_MODEL_VRAM_MB", "2000") or "2000"))
    except ValueError:
        per = 2000
    if free_mb <= 0:
        return 1
    return max(1, int(free_mb * 0.75 / per))
