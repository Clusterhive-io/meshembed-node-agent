"""The agent switches huggingface_hub's telemetry OFF itself, before the library is loaded, on every system
(auditor MAIN 12:47:48Z point 2: without it the library fetches huggingface.co/api/agent-harnesses once a day).
Red first."""
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

pytestmark = pytest.mark.unit


def _run(code, env_extra=None):
    env = {k: v for k, v in os.environ.items() if k != "HF_HUB_DISABLE_TELEMETRY"}
    env.update(env_extra or {})
    code = f"import sys; sys.path.insert(0, {str(ROOT)!r})\n" + code
    return subprocess.run([sys.executable, "-I", "-B", "-c", code], cwd=str(ROOT), env=env,
                          capture_output=True, text=True, timeout=120)


def test_importing_the_agent_sets_the_switch_before_the_library_loads():
    code = ("import os, sys\n"
            "import meshembed_node\n"
            "assert os.environ.get('HF_HUB_DISABLE_TELEMETRY') == '1', 'switch not set'\n"
            "assert 'huggingface_hub' not in sys.modules, 'library loaded before the switch'\n"
            "print('ok')\n")
    r = _run(code)
    assert r.returncode == 0 and "ok" in r.stdout, r.stderr


def test_a_set_to_zero_is_overridden_by_the_agent():
    code = ("import os\nimport meshembed_node\n"
            "assert os.environ['HF_HUB_DISABLE_TELEMETRY'] == '1'\nprint('ok')\n")
    r = _run(code, {"HF_HUB_DISABLE_TELEMETRY": "0"})
    assert r.returncode == 0 and "ok" in r.stdout, r.stderr


def test_the_switch_is_in_the_package_entry_point_text():
    src = (ROOT / "meshembed_node" / "__init__.py").read_text(encoding="utf-8")
    assert "HF_HUB_DISABLE_TELEMETRY" in src
    assert src.index("HF_HUB_DISABLE_TELEMETRY") < src.index("importlib")  # before any import of the library
