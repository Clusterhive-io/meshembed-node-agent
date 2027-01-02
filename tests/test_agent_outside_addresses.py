"""Every outside address the agent can contact is named here (auditor MAIN 2027-01-01 12:47:48Z point 2; 13:04Z).
A new address in the package turns this red. Three parts:
1. the host names written in the package source are on the allow list, or on the KNOWN OPEN list (named, with its line);
2. the KNOWN OPEN list is exactly what is listed here: a new exception must be added by the auditor's word, not silently;
3. importing the package looks up no name outside the allow list (a recorder on the resolver during the imports).
Allowed: our server (production and the sandbox), the release files (GitHub), localhost. The model files (huggingface.co)
are reached only when a model is fetched, through huggingface_hub.snapshot_download (meshembed_node/embed_pins.py); the
library's telemetry is off (HF_HUB_DISABLE_TELEMETRY, meshembed_node/__init__.py). Not a name of its own in the source."""
import re
import socket
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[1]
PKG = ROOT / "meshembed_node"

ALLOWED = {
    "meshembed.clusterhive.io",          # our server (production)
    "sandbox-meshembed.clusterhive.io",  # our server (sandbox)
    "github.com",                        # release tarballs, self-update (worker.py, updater.py)
    "raw.githubusercontent.com",         # release installer and SHA256SUMS
    "localhost",
    "127.0.0.1",
}
# OPEN: worker.py (_resolve_cf_loc) asks Cloudflare's trace endpoint for the node's country, on the first poll of each start.
# It sends the node's own address to a third party. Not allowed silently: the auditor decides (keep, or remove).
KNOWN_OPEN = {"one.one.one.one"}

HOST_RE = re.compile(r"https?://([A-Za-z0-9._-]+)")


def _hosts_in_source():
    found = {}
    for p in sorted(PKG.glob("*.py")):
        for m in HOST_RE.finditer(p.read_text(encoding="utf-8", errors="replace")):
            found.setdefault(m.group(1), set()).add(p.name)
    return found


def test_every_host_named_in_the_package_is_allowed_or_known_open():
    hosts = _hosts_in_source()
    unknown = {h: sorted(files) for h, files in hosts.items() if h not in ALLOWED and h not in KNOWN_OPEN}
    assert not unknown, f"outside addresses not on the allow list: {unknown}"


def test_the_known_open_list_is_exactly_the_one_listed_here():
    assert KNOWN_OPEN == {"one.one.one.one"}
    hosts = _hosts_in_source()
    assert "one.one.one.one" in hosts and "worker.py" in hosts["one.one.one.one"]


def test_importing_the_package_looks_up_no_name_outside_the_allow_list(monkeypatch):
    looked_up = []
    real = socket.getaddrinfo

    def record(host, *a, **k):
        looked_up.append(str(host))
        return real(host, *a, **k)

    for name in [m for m in list(sys.modules) if m == "meshembed_node" or m.startswith("meshembed_node.")]:
        monkeypatch.delitem(sys.modules, name, raising=False)
    monkeypatch.setattr(socket, "getaddrinfo", record)
    sys.path.insert(0, str(ROOT))
    try:
        import importlib
        importlib.import_module("meshembed_node")
        importlib.import_module("meshembed_node.worker")
        importlib.import_module("meshembed_node.mldsa_probe")
    finally:
        sys.path.remove(str(ROOT))
    outside = sorted(set(looked_up) - ALLOWED - KNOWN_OPEN)
    assert not outside, f"the import looked up names outside the allow list: {outside}"
