"""The figures and the command line of the Windows server, against the serve-nodraft unit's own flags. Pure."""
import re
from pathlib import Path

import pytest

from meshembed_node import win_launch_plan as P

pytestmark = pytest.mark.unit

UNIT = Path(__file__).resolve().parents[2] / "ops" / "di" / "units" / "meshembed-serve-nodraft.service"


def test_need_is_size_times_the_factor_plus_512_with_and_without_repack():
    assert P.need_mb(0, repack=False) == 512
    assert P.need_mb(800, repack=False) == 1512          # 800 x 1.25 + 512
    assert P.need_mb(800, repack=True) == 1912           # (800 x 1.25) x 1.4 + 512
    assert P.need_mb(1000, repack=False) == 1762


def test_the_two_measured_points_are_covered_by_the_rule():
    assert P.need_mb(513, repack=False) >= 1065          # Windows: a 513 MB file used 1,065 MB
    assert P.need_mb(1237, repack=False) >= 1549         # Linux: a 1,237 MB file used 1,549 MB


def test_the_limit_is_the_smallest_of_free_minus_reserve_three_quarters_and_the_owner_cap():
    assert P.memory_limit_mb(free_mb=6000, total_mb=16000, reserve_mb=1024) == min(6000 - 1024, 12000)
    assert P.memory_limit_mb(free_mb=20000, total_mb=16000, reserve_mb=1024, owner_cap_mb=4000) == 4000
    assert P.memory_limit_mb(free_mb=500, total_mb=16000, reserve_mb=1024) == 0


def test_the_reserve_has_no_default():
    with pytest.raises(TypeError):
        P.memory_limit_mb(free_mb=6000, total_mb=16000)


def test_repack_is_decided_from_the_free_memory_that_the_limit_uses():
    assert P.repack_for(32768) is True and P.repack_for(32767) is False


def test_a_model_that_does_not_fit_its_limit_is_model_too_big_and_nothing_is_made():
    limit = P.memory_limit_mb(free_mb=3000, total_mb=8000, reserve_mb=1024)
    assert not P.fits(P.need_mb(2000, repack=False), limit)
    assert P.fits(P.need_mb(100, repack=False), limit)


def test_threads_are_physical_minus_two_within_one_and_six():
    assert P.threads_for(2) == 1 and P.threads_for(4) == 2 and P.threads_for(32) == 6


def test_unknown_physical_cores_are_half_the_logical_ones():
    assert P.physical_or_half(None, 16) == 8 and P.physical_or_half(4, 16) == 4


def test_processor_share_is_threads_over_logical_times_10000_within_bounds():
    assert P.processor_share(4, 8) == 5000
    assert P.processor_share(6, 6) == 10000
    assert 1 <= P.processor_share(1, 100000) <= 10000


def test_the_command_line_equals_the_serve_nodraft_units_line_word_by_word_with_our_values():
    """The unit's ExecStart with our values put in for its variables, compared word by word behind the program's name:
    nothing may drift, neither a flag, a value nor an order (auditor-3 20:45:32Z, 2)."""
    unit = UNIT.read_text(encoding="utf-8")
    words = re.search(r"^ExecStart=(.*)$", unit, re.M).group(1).split()[1:]
    subst = {"${MODEL}": "model.gguf", "${THREADS}": "4", "${CTX}": "4096", "${SLOTS}": "2", "$REPACK_FLAG": "--no-repack"}
    expected = []
    for k, w in enumerate(words):
        if k > 0 and words[k - 1] == "--host":
            expected.append("serve.sock")                # the socket's path
        else:
            expected.append(subst.get(w, w))
    assert not any("${" in w or w.startswith("$") for w in expected), expected
    ours = P.command_line("llama-server.exe", "model.gguf", 4096, 2, 4, "serve.sock", free_mb=8000)
    assert ours[1:] == expected, list(zip(ours[1:], expected))


def test_a_plan_beyond_the_measured_pair_is_refused_with_its_word_and_first():
    with pytest.raises(P.LaunchRefused) as ex:
        P.check_pair(8193, 2)
    assert ex.value.word == "plan_refused"
    with pytest.raises(P.LaunchRefused) as ex2:
        P.command_line("p", "m", 4096, 3, 1, "serve.sock", free_mb=8000)
    assert ex2.value.word == "plan_refused"
    assert "--parallel" in P.command_line("p", "m", 4096, 1, 1, "serve.sock", free_mb=8000)


def test_the_repack_flag_follows_the_same_decision_as_the_limit():
    assert "--repack" in P.command_line("p", "m", 1, 1, 1, "s.sock", free_mb=40000)
    assert "--no-repack" in P.command_line("p", "m", 1, 1, 1, "s.sock", free_mb=8000)


def test_a_draft_model_is_not_in_the_command_line():
    assert "-md" not in P.command_line("p", "m", 1, 1, 1, "s.sock", free_mb=1)


def test_the_socket_must_be_a_sock_file_or_the_command_line_is_refused():
    with pytest.raises(P.LaunchRefused) as sx:
        P.command_line("p", "m", 1, 1, 1, "127.0.0.1:8080", free_mb=8000)
    assert sx.value.word == "server_not_started"
    assert "serve.sock" in P.command_line("p", "m", 1, 1, 1, "serve.sock", free_mb=8000)


def test_the_owners_processor_cap_is_applied_to_the_share():
    assert P.processor_share(4, 8) == 5000
    assert P.processor_share(4, 8, owner_cap_rate=2000) == 2000          # 2,000 = 20 % of the machine
    assert P.processor_share(4, 8, owner_cap_rate=20000) == 5000


def test_the_processor_step_refuses_a_missing_feature_and_passes_when_it_cannot_tell_or_has_all():
    from meshembed_node import cpu_guard as CG
    full = set(CG.REQUIRED_X86)
    P.processor_refusal(full, "AMD64")                              # all there: passes
    P.processor_refusal(None, "AMD64")                              # cannot tell: passes
    with pytest.raises(P.LaunchRefused) as ex:
        P.processor_refusal(full - {"fma"}, "AMD64")
    assert ex.value.word == "cpu_unsupported"
