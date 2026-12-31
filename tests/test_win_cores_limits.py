"""The owner's core limits on the Windows chat (auditor-3 07:00:25Z, WIN-CHAT-CORE-LIMITS): max_cpu_cores and reserve_cpu_cores
are read like the agent reads them (resources.cores_allowed, percent first), the reserve is taken off before the threads are
counted, and the threads and the job's share both come from that one ceiling. A console name the launcher does not know fails."""
import ast
import inspect
import os

import pytest

from meshembed_node import win_launch_pieces as PC
from meshembed_node import win_launch_plan as P
from meshembed_node import resources as RES

pytestmark = pytest.mark.unit

# The owner's limit names the launcher reads (read_figures, cores_ceiling, cores_allowed). The console's list is compared by name below.
# Moved here from win_launch_pieces.py (auditor-3 09:59:37Z; auditor MAIN 10:00:03Z): their only reader is this file, so a mention in
# the program can no longer keep a label alive.
OWNER_LIMITS_READ = ("max_ram_gb", "max_cpu_pct", "max_cpu_cores", "reserve_ram_gb", "reserve_cpu_cores")
NOT_FOR_THE_CHAT = {
    "max_vram_gb": "the chat is CPU-only on Windows (no GPU in its start)",
    "max_concurrent_chunks": "batch work's own slot count; the chat's slots come from its plan",
    "gpu_indices": "the GPU list; the chat is CPU-only",
}

HERE = os.path.dirname(os.path.abspath(__file__))
TENANCY = os.path.join(HERE, "..", "..", "backend", "app", "tenancy.py")


def test_no_limit_means_no_ceiling():
    assert P.cores_ceiling({}, 8) is None
    assert P.threads_within(8, None) == 6                     # threads_for: physical 8 minus two


def test_max_cpu_cores_is_a_ceiling_and_is_clamped_to_the_machine():
    assert P.cores_ceiling({"max_cpu_cores": 2}, 8) == 2
    assert P.cores_ceiling({"max_cpu_cores": 20}, 8) == 8     # more than the machine: the machine
    assert P.cores_ceiling({"max_cpu_cores": 0}, 8) is None   # zero: no ceiling (the agent's rule)


def test_max_cpu_pct_wins_over_max_cpu_cores_as_in_the_agent():
    assert P.cores_ceiling({"max_cpu_pct": 50, "max_cpu_cores": 2}, 8) == 4
    assert P.cores_ceiling({"max_cpu_pct": 100, "max_cpu_cores": 2}, 8) is None  # 100% is no ceiling, and the cores are not read then (the agent)


def test_reserve_cpu_cores_comes_off_the_machine_before_the_threads_are_counted():
    assert P.cores_ceiling({"reserve_cpu_cores": 2}, 8) == 6
    assert P.cores_ceiling({"reserve_cpu_cores": 2, "max_cpu_cores": 3}, 8) == 3
    assert P.cores_ceiling({"reserve_cpu_cores": 2, "max_cpu_cores": 7}, 8) == 6
    assert P.cores_ceiling({"reserve_cpu_cores": 9}, 8) == 1  # everything reserved: one core, never zero


def test_threads_never_exceed_the_ceiling_and_the_share_follows_them():
    cap = P.cores_ceiling({"max_cpu_cores": 2}, 8)
    threads = P.threads_within(8, cap)
    assert threads == 2
    assert P.processor_share(threads, 8, None) == 2500         # two of eight processors
    assert P.threads_within(8, P.cores_ceiling({"reserve_cpu_cores": 2}, 8)) == 6


def test_the_job_share_is_capped_by_the_owner_rate_when_one_is_set():
    assert P.processor_share(6, 8, 2500) == 2500
    assert P.processor_share(2, 8, 7500) == 2500


def test_read_figures_names_every_limit_it_reads():
    """The names are read by read_figures itself, or by cores_ceiling and resources.cores_allowed, which it calls."""
    src = inspect.getsource(PC.read_figures) + inspect.getsource(P.cores_ceiling) + inspect.getsource(RES.cores_allowed)
    for name in OWNER_LIMITS_READ:
        assert f'"{name}"' in src, name


def _console_limit_names():
    """The names the console allows (tenancy.limit_capacity_fields), read from its source, not imported (backend code)."""
    tree = ast.parse(open(TENANCY, encoding="utf-8").read())
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "limit_capacity_fields":
            for ret in ast.walk(node):
                if isinstance(ret, ast.Return) and isinstance(ret.value, ast.Tuple):
                    return {e.value for e in ret.value.elts if isinstance(e, ast.Constant)}
    raise AssertionError("limit_capacity_fields not found")


def test_every_console_limit_is_read_by_the_launcher_or_named_as_not_for_the_chat():
    """A name the console adds, that is in neither list, fails here (auditor-3 07:00:25Z)."""
    console = _console_limit_names()
    known = set(OWNER_LIMITS_READ) | set(NOT_FOR_THE_CHAT)
    assert console == known, {"console only": sorted(console - known), "launcher only": sorted(known - console)}


class _Asked(dict):
    """A limits dict that writes down every name it is asked for (auditor-3 09:59:37Z: the table is a claim until each name is read)."""
    def __init__(self, data):
        super().__init__(data)
        self.asked = set()

    def get(self, key, default=None):
        self.asked.add(key)
        return super().get(key, default)


def test_each_owner_limit_name_in_the_table_is_really_asked_for_by_read_figures():
    class VM:
        available = 8 * 1024 * 1024 * 1024
        total = 16 * 1024 * 1024 * 1024
    # max_cpu_pct wins over max_cpu_cores (cores_allowed), so max_cpu_cores is asked only without a percentage: two reads, both counted
    asked = set()
    for limits in (_Asked({"max_ram_gb": 8, "max_cpu_pct": 50, "reserve_ram_gb": 1, "reserve_cpu_cores": 1}),
                   _Asked({"max_ram_gb": 8, "max_cpu_cores": 2, "reserve_ram_gb": 1, "reserve_cpu_cores": 1})):
        PC.read_figures(limits, vm=VM(), logical=8)
        asked |= limits.asked
    missing = [n for n in OWNER_LIMITS_READ if n not in asked]
    assert not missing, ("in the table but never asked for by read_figures:", missing)
