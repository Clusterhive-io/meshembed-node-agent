"""start_server step 6 (pure): open once, sum through the same handle, the words, the folder listing. Any machine."""
import hashlib
import io

import pytest

from meshembed_node import win_launch_files as W
from meshembed_node.win_launch_plan import LaunchRefused

pytestmark = pytest.mark.unit


def _sha(b):
    return hashlib.sha256(b).hexdigest()


def test_the_sum_is_read_through_the_same_handle_and_kept_open():
    data = b"runtime bytes" * 1000
    opened = []

    def opener(path):
        f = io.BytesIO(data)
        opened.append(f)
        return f
    handle, digest = W.open_and_sum(opener, "llama.exe", _sha(data), W.RUNTIME_WORD, W.RUNTIME_WORD)
    assert digest == _sha(data) and len(opened) == 1 and handle is opened[0]
    assert not handle.closed, "the handle stays open until the server is seen gone"


def test_a_wrong_sum_is_the_word_of_the_file_and_the_handle_is_closed():
    data = b"other"
    closed = []

    class F(io.BytesIO):
        def close(self):
            closed.append(True)
            super().close()
    with pytest.raises(LaunchRefused) as ex:
        W.open_and_sum(lambda p: F(data), "model.gguf", _sha(b"expected"), W.MODEL_WORD, W.MODEL_MISSING)
    assert ex.value.word == "model_sum_wrong" and closed == [True]


def test_a_file_that_cannot_be_opened_is_the_word_of_its_sum():
    def boom(p):
        raise OSError("the file is locked")
    with pytest.raises(LaunchRefused) as ex:
        W.open_and_sum(boom, "llama.exe", "x", W.RUNTIME_WORD, W.RUNTIME_WORD)
    assert ex.value.word == "runtime_sum_wrong"


def test_an_extra_file_in_the_program_folder_is_runtime_sum_wrong():
    with pytest.raises(LaunchRefused) as ex:
        W.check_folder(["llama.exe", "extra.dll"], {"llama.exe": "x"})
    assert ex.value.word == "runtime_sum_wrong"
    W.check_folder(["llama.exe"], {"llama.exe": "x"})


def test_a_missing_model_is_model_not_staged_word_in_the_list():
    from meshembed_node import win_launch_words as WD
    assert W.MODEL_MISSING in WD.REFUSAL_WORDS and W.RUNTIME_WORD in WD.REFUSAL_WORDS and W.MODEL_WORD in WD.REFUSAL_WORDS


def test_a_missing_model_is_model_not_staged_not_a_sum_word():
    def missing(p):
        raise FileNotFoundError(p)
    with pytest.raises(LaunchRefused) as ex:
        W.open_and_sum(missing, "model.gguf", "x", W.MODEL_WORD, W.MODEL_MISSING)
    assert ex.value.word == "model_not_staged"


def test_a_notwanted_or_other_base_exception_passes_through_and_the_handle_closes():
    closed = []

    class F(io.BytesIO):
        def read(self, n=-1):
            raise KeyboardInterrupt()

        def close(self):
            closed.append(True)
            super().close()
    with pytest.raises(KeyboardInterrupt):
        W.open_and_sum(lambda p: F(b"x"), "llama.exe", "x", W.RUNTIME_WORD, W.RUNTIME_WORD)
    assert closed == [True]


def test_the_folder_is_compared_without_case_and_a_folder_inside_is_an_extra():
    W.check_folder(["LLAMA.EXE"], {"llama.exe": "x"})
    with pytest.raises(LaunchRefused):
        W.check_folder(["llama.exe", "Sub"], {"llama.exe": "x"}, folders=frozenset({"Sub"}))


def _shaof(b):
    return hashlib.sha256(b).hexdigest()


class _Stop(Exception):
    pass


def test_open_all_closes_every_handle_once_when_the_third_of_five_fails():
    files = [(f"f{i}", _shaof(b"x%d" % i), W.RUNTIME_WORD, W.RUNTIME_WORD) for i in range(5)]
    made, closed = [], []

    class F(io.BytesIO):
        def close(self):
            closed.append(self)
            super().close()

    def opener(path):
        i = int(path[1:])
        if i == 2:
            return F(b"wrong")                                # the third: its sum is wrong
        f = F(b"x%d" % i)
        made.append(f)
        return f
    with pytest.raises(LaunchRefused):
        W.open_all(files, opener, still_wanted=lambda: True, seconds_left=lambda: 3600, not_wanted_exc=_Stop)
    # the bad third is closed by its own sum check, the two before it by the rollback: three closes, each on its own handle
    assert len(closed) == 3 and len(set(map(id, closed))) == 3 and len(made) == 2, "each opened handle is closed once"


def test_a_stop_while_the_list_is_opened_raises_the_callers_exception_and_closes_what_was_opened():
    files = [(f"f{i}", _shaof(b"x%d" % i), W.RUNTIME_WORD, W.RUNTIME_WORD) for i in range(4)]
    closed = []
    asked = {"n": 0}

    class F(io.BytesIO):
        def close(self):
            closed.append(True)
            super().close()

    def still():
        asked["n"] += 1
        return asked["n"] <= 2                              # the stop comes at the third piece
    with pytest.raises(_Stop):
        W.open_all(files, lambda p: F(b"x" + p[1:].encode()), still_wanted=still, seconds_left=lambda: 3600,
                   not_wanted_exc=_Stop)
    assert len(closed) == 1, "the stop is heard inside the file being read: that handle is closed, once"


def test_the_plan_time_is_asked_at_each_piece_and_a_short_plan_is_refused():
    files = [("f0", _shaof(b"x0"), W.RUNTIME_WORD, W.RUNTIME_WORD)]
    with pytest.raises(LaunchRefused) as ex:
        W.open_all(files, lambda p: io.BytesIO(b"x0"), still_wanted=lambda: True, seconds_left=lambda: 30,
                   not_wanted_exc=_Stop)
    assert ex.value.word == "plan_expires_too_soon"


def test_a_stop_during_one_big_file_is_heard_at_a_piece_and_its_handle_is_closed():
    big = bytes(3 << 20)                                   # three MiB: three pieces
    closed = []
    asked = {"n": 0}

    class F(io.BytesIO):
        def close(self):
            closed.append(True)
            super().close()

    def still():
        asked["n"] += 1
        return asked["n"] < 3                              # the stop comes at the third piece of this one file
    with pytest.raises(_Stop):
        W.open_all([("model.gguf", _shaof(big), W.MODEL_WORD, W.MODEL_MISSING)], lambda p: F(big),
                   still_wanted=still, seconds_left=lambda: 3600, not_wanted_exc=_Stop)
    assert closed == [True], "the one file's handle is closed once"


def test_a_missing_program_file_is_runtime_sum_wrong_and_a_missing_model_is_model_not_staged():
    def missing(p):
        raise FileNotFoundError(p)
    with pytest.raises(LaunchRefused) as ex:
        W.open_all([("llama.exe", "x", W.RUNTIME_WORD, W.RUNTIME_WORD)], missing,
                   still_wanted=lambda: True, seconds_left=lambda: 3600, not_wanted_exc=_Stop)
    assert ex.value.word == "runtime_sum_wrong"
    with pytest.raises(LaunchRefused) as ex2:
        W.open_all([("model.gguf", "x", W.MODEL_WORD, W.MODEL_MISSING)], missing,
                   still_wanted=lambda: True, seconds_left=lambda: 3600, not_wanted_exc=_Stop)
    assert ex2.value.word == "model_not_staged"
