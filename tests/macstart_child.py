"""Mac start, simulated (developer, 2026-12-26; auditor MAIN 08:48:54Z, auditor-3 08:49:08Z): the node's start AS ON A MAC,
in a fresh interpreter, with the REAL Encoder and the room rule.

    python macstart_child.py <node-agent dir> <stub backend url> <home dir>

Simulated, and nothing else: sys.platform "darwin" and platform.system() "Darwin" (set only after the imports, as in
winstart_child.py); free memory through psutil.virtual_memory (what the Mac's membudget path reads), from
MESHEMBED_SIM_AVAIL_MB ("unreadable" makes the read fail); no cgroup (membudget.cgroup_memory -> nothing); no split
unit running; no systemctl on the PATH. Replaced, because no network or GPU exists here: the pin table, the file
download and the hash (embed_pins.prepare / weights_sha / load_table: sparse files of the sizes in
MESHEMBED_SIM_MODELS) and the ST loader (encoder._ST). Everything else is the node's own code: the Encoder's offer,
room(), _offer_with_room, the poll payload.

Env read here: MESHEMBED_SIM_MODELS="id=MB,id=MB,..." (the models the stub's pin table holds, their file sizes),
MESHEMBED_SIM_ROOM="always" (the control: the room check says yes to everything).
"""
import os
import sys

node_agent, backend, home = sys.argv[1], sys.argv[2], sys.argv[3]
MIB = 1024 * 1024
SIZES = {}
for part in os.environ.get("MESHEMBED_SIM_MODELS", "").split(","):
    if "=" in part:
        name, mb = part.split("=", 1)
        SIZES[name.strip()] = int(mb) * MIB
FIRST = next(iter(SIZES))

os.environ.update(HOME=home, USERPROFILE=home, ProgramData=os.path.join(home, "ProgramData"),
                  MESHEMBED_BACKEND=backend, MESHEMBED_NODE_API_KEY="test-node-key", MESHEMBED_NODE_ID="node-macsim",
                  MESHEMBED_AGENT_HOST="1", MESHEMBED_SERVE="1", MESHEMBED_WORKERS="1", MESHEMBED_MODEL=FIRST,
                  MESHEMBED_POLL_MIN_S="1")
# no systemctl on the PATH: a Mac has none
os.environ["PATH"] = os.path.dirname(sys.executable)
sys.path.insert(0, node_agent)

import importlib  # noqa: E402
import pkgutil  # noqa: E402

import meshembed_node  # noqa: E402

LINUX_ONLY_BY_DESIGN = {"serve_launch", "split_launch", "limits_apply"}   # root launchers, "python -m" only
for m in sorted(pkgutil.iter_modules(meshembed_node.__path__), key=lambda m: m.name):
    if m.name in LINUX_ONLY_BY_DESIGN:
        continue
    importlib.import_module(f"meshembed_node.{m.name}")
print("MACSTART walk ok", flush=True)

import psutil  # noqa: E402
import meshembed_node.membudget as _mb  # noqa: E402
from meshembed_node import embed_pins, encoder as _enc, split_handoff  # noqa: E402
from meshembed_node import worker  # noqa: E402
from meshembed_node.config import Config  # noqa: E402

SIM = os.environ.get("MESHEMBED_SIM_AVAIL_MB", "16000")


class _VM:
    def __init__(self, avail):
        self.available = avail


def _virtual_memory():
    if SIM == "unreadable":
        raise OSError("simulated: memory not readable")
    return _VM(float(SIM) * MIB)


psutil.virtual_memory = _virtual_memory                                   # the Mac's reading, as membudget takes it
_mb.cgroup_memory = lambda *a, **k: {"limit": None, "high": None, "max": None, "current": None, "inactive_file": None}
split_handoff.split_running = lambda: False


def _fake_prepare(model_id, table=None, *, download=None):
    if model_id not in SIZES:
        raise embed_pins.PinError(f"not_pinned:{model_id}")
    d = os.path.join(home, "pins", model_id.replace("/", "__"))
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "weights.bin"), "wb") as f:
        f.truncate(SIZES[model_id])                                       # a sparse file of the stated size
    return d


class _FakeST:                                                            # no weights are loaded
    def __init__(self, path, device=None, **k):
        self.path = path


embed_pins.prepare = _fake_prepare
embed_pins.weights_sha = lambda model_id, table=None: ("sim-" + model_id).ljust(64, "0")
embed_pins.load_table = lambda path=None: {k: {"files": {"weights.bin": "0" * 64}, "revision": "sim"} for k in SIZES}
_enc._ST = _FakeST
_enc._HAVE_ST = True
_enc._apply_precision = lambda st, name: st
_enc._compute_model_sha = lambda st, name: ("sim-" + name).ljust(64, "0")
worker._llm_warm = lambda *a, **k: None
worker._power_idle_loop = lambda *a, **k: None
if os.environ.get("MESHEMBED_SIM_ROOM") == "always":                      # the control: no room question
    worker.embed_room_ok = lambda *a, **k: True

import re  # noqa: E402

# The version a running node reports comes from the installed package's metadata, which this venv does not have: the
# value is taken from pyproject.toml, the same source (the test checks it equals the file's version).
_pyproject = open(os.path.join(node_agent, "pyproject.toml"), encoding="utf-8").read()
meshembed_node.__version__ = re.search(r'^version = "([^"]+)"', _pyproject, re.M).group(1)

cfg = Config()
sys.platform = "darwin"                                                 # only now, around the start call
import platform as _plat  # noqa: E402

_plat.system = lambda: "Darwin"
print("MACSTART run", flush=True)
worker.run(cfg)
