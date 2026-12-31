"""The set's MANIFEST (auditor-3 02:06:22Z, 1; 02:06:34Z): pure tests. The expected sum is the sum of the bytes handed in, so
the rules are tested on synthetic text; the real constant is checked against the recut doc by its own test. Run in memory."""
import hashlib
import os

import pytest

from meshembed_node import win_launch_env as ENV
from meshembed_node import win_launch_manifest as M
from meshembed_node.win_launch_plan import LaunchRefused

pytestmark = pytest.mark.unit

H1, H2, H3 = "a" * 64, "b" * 64, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def _data(text: str) -> bytes:
    return text.encode("utf-8")


def _expected(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _ok(text: str):
    data = _data(text)
    return M.parse(data, expected_sum=_expected(data))


def _refused(text: str) -> str:
    data = _data(text)
    with pytest.raises(LaunchRefused) as ex:
        M.parse(data, expected_sum=_expected(data))
    return ex.value.word


def test_the_three_lines_of_the_set_parse_in_order_with_their_sums():
    text = f"{H1}  ./llama-server.exe\n{H2}  ./ggml-rpc-server.exe\n{H3}  ./SYMLINKS.txt\n"
    assert _ok(text) == [("llama-server.exe", H1), ("ggml-rpc-server.exe", H2), ("SYMLINKS.txt", H3)]


def test_exactly_one_leading_dot_slash_is_taken_off_and_no_more():
    assert _refused(f"{H1}  ././llama-server.exe\n") == "runtime_sum_wrong"
    assert _refused(f"{H1}  llama-server.exe\n") == "runtime_sum_wrong"          # no ./ at all


@pytest.mark.parametrize("name", ["sub/x.exe", "sub\\x.exe", "C:x.exe", "../x.exe", "a..b.exe", "."])
def test_a_name_that_is_not_plain_is_refused(name):
    assert _refused(f"{H1}  ./{name}\n") == "runtime_sum_wrong"


def test_the_same_name_twice_is_refused_even_in_other_case():
    assert _refused(f"{H1}  ./llama-server.exe\n{H2}  ./LLAMA-SERVER.EXE\n") == "runtime_sum_wrong"


def test_a_line_with_one_space_or_a_short_sum_is_refused():
    assert _refused(f"{H1} ./llama-server.exe\n") == "runtime_sum_wrong"
    assert _refused("abc  ./llama-server.exe\n") == "runtime_sum_wrong"


def test_an_empty_manifest_is_refused():
    assert _refused("") == "runtime_sum_wrong"


def test_a_manifest_whose_own_sum_is_not_the_constant_is_refused_before_any_line_is_read():
    with pytest.raises(LaunchRefused) as ex:
        M.parse(_data(f"{H1}  ./llama-server.exe\n"))            # default: the real constant
    assert ex.value.word == "runtime_sum_wrong"


def test_the_constant_is_the_full_sum_and_the_folder_takes_its_first_eight():
    assert len(ENV.SET_W_SUM) == 64
    assert ENV.SET_W_RT == ENV.SET_W_SUM[:8] == "798580d8"
    recut = open(os.path.join(os.path.dirname(__file__), "..", "..", "docs", "RECUT_W_2026-10-23.md"), encoding="utf-8").read() \
        if os.path.exists(os.path.join(os.path.dirname(__file__), "..", "..", "docs", "RECUT_W_2026-10-23.md")) else ""
    if recut:
        assert ENV.SET_W_SUM in recut


def test_files_for_plan_lists_the_set_then_the_model_with_their_words(tmp_path):
    data = _data(f"{H1}  ./llama-server.exe\n{H2}  ./ggml-rpc-server.exe\n")
    paths = {"rt": str(tmp_path / "rt"), "m": str(tmp_path / "m")}
    items = M.files_for_plan(paths, "c" * 64, data, expected_sum=_expected(data))
    assert [i[1] for i in items] == [H1, H2, "c" * 64]
    assert items[0][2:] == ("runtime_sum_wrong", "runtime_missing")
    assert items[2][2:] == ("model_sum_wrong", "model_not_staged")
    assert items[2][0].endswith("c" * 64 + ".gguf")


def test_the_manifest_lies_beside_the_set_folder_and_is_named_after_the_set():
    p = M.manifest_path({"rt": os.path.join("base", "rt", "798580d8")})
    assert p == os.path.join("base", "rt", "798580d8.sha256") == os.path.join("base", "rt", ENV.MANIFEST_NAME)
