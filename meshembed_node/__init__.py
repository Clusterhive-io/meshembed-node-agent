"""MeshEmbed Node — GPU worker daemon."""
from __future__ import annotations

# The agent switches huggingface_hub's telemetry OFF itself, before the library is loaded, on every system (auditor MAIN
# 2027-01-01 12:47:48Z): without it the library asks huggingface.co/api/agent-harnesses once a day. Forced, not defaulted.
import os as _os
_os.environ["HF_HUB_DISABLE_TELEMETRY"] = "1"

try:
    from importlib.metadata import version as _pkg_version, PackageNotFoundError
    try:
        __version__ = _pkg_version("meshembed-node")
    except PackageNotFoundError:
        __version__ = "0.0.0+unknown"
except Exception:
    __version__ = "0.0.0+unknown"
