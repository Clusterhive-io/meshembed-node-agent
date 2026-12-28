"""SEALED-MISMATCH through the loop (developer, 2026-12-26; auditor MAIN 13:55:57Z): the worker runs in a fresh interpreter
against a stub server (parent test). The encoder is a spy: a marker file is written when it is called. The node's key is set
by the parent through the environment. Nothing else is replaced except the warm-up and idle threads."""
import os
import sys

node_agent, backend, home = sys.argv[1], sys.argv[2], sys.argv[3]
os.environ.update(HOME=home, USERPROFILE=home, MESHEMBED_BACKEND=backend, MESHEMBED_NODE_API_KEY="test-node-key",
                  MESHEMBED_NODE_ID="node-sealedloop", MESHEMBED_AGENT_HOST="0", MESHEMBED_SERVE="0",
                  MESHEMBED_WORKERS="1", MESHEMBED_POLL_MIN_S="1", MESHEMBED_POLL_MAX_S="1")
sys.path.insert(0, node_agent)

from meshembed_node import worker  # noqa: E402
from meshembed_node.config import Config  # noqa: E402

MARK = os.path.join(home, "ENCODE_CALLED")


class SpyEncoder:
    def __init__(self, *a, **k):
        pass

    def ensure_default_loaded(self):
        return None

    def installed_models(self):
        return []

    def set_served_models(self, *a, **k):
        return None

    def set_room_check(self, *a, **k):
        return None

    def encode(self, texts, model_name=None):
        with open(MARK, "w") as f:
            f.write("called")
        return [[0.1, 0.2, 0.3, 0.4] for _ in texts], 0.01, "sim-sha"

    def __getattr__(self, name):
        return lambda *a, **k: None


worker.Encoder = SpyEncoder
worker._llm_warm = lambda *a, **k: None
worker._power_idle_loop = lambda *a, **k: None
cfg = Config()
cfg.encryption_privkey = os.environ["SIM_PRIV"]
cfg.encryption_pubkey = os.environ["SIM_PUB"]
print("SEALEDLOOP run", flush=True)
worker.run(cfg)
