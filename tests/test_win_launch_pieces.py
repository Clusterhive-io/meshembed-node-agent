"""Pure tests of win_launch_pieces (auditor-3 01:51:09Z, 01:52:23Z). Windows calls are faked; Linux paths only (no ntpath
joins), so nothing here touches a real folder but the temp folder of the test. Run in memory: no lock needed."""
import hashlib
import os
import types

import pytest

from meshembed_node import win_launch_pieces as PC
from meshembed_node import win_launcher as L
from meshembed_node import win_launch_job as JOB
from meshembed_node.win_launch_plan import LaunchRefused

pytestmark = pytest.mark.unit


class _Api0:
    def __init__(self):
        self.closed = []

    def make_output_pipe(self):
        return (101, 102)

    def close(self, h):
        self.closed.append(h)

    def is_link(self, path):
        return False

    def owner_user_sid(self):
        return "S-1-5-21-1-2-3-1001"

    def read_output(self, h, n):
        return b""


def _paths(root):
    return {"base": root, "rt": os.path.join(root, "rt"), "m": os.path.join(root, "m"),
            "s": os.path.join(root, "s"), "socket": os.path.join(root, "s", "c.sock")}


def _figures(**over):
    base = dict(cpu_flags=set(), physical=8, logical=8, free_mb=40000, total_mb=64000, reserve_mb=1024,
                owner_cap_mb=None, owner_cap_rate=None)
    base.update(over)
    return PC.Figures(**base)


MODEL_BYTES = b"x" * (1024 * 1024)
MODEL_SHA = hashlib.sha256(MODEL_BYTES).hexdigest()     # the plan's sha is the model file's own sum


def _pieces(tmp_path, figures=None, model_bytes=MODEL_BYTES, api0=None, api_for=None, root=None,
            files=None, open_one=None):
    root = root or str(tmp_path)
    paths = _paths(root)
    for d in (paths["rt"], paths["m"]):
        os.makedirs(d, exist_ok=True)
    with open(os.path.join(paths["m"], MODEL_SHA + ".gguf"), "wb") as fh:
        fh.write(model_bytes)
    api0 = api0 or _Api0()
    pieces = PC.windows_pieces(paths, lambda: figures or _figures(), ctx=4096, slots=1, model_sha=MODEL_SHA,
                               files=files or [], local_dir=root, api0=api0,
                               api_for=api_for or (lambda h: types.SimpleNamespace(write=h)),
                               open_one=open_one or (lambda p: None),
                               still_wanted=lambda: True, seconds_left=lambda: 9999, not_wanted_exc=RuntimeError,
                               output_keeper=object())
    return pieces, paths, api0


def _listed(paths, program_bytes=b"program", model_bytes=MODEL_BYTES):
    """The two files as the list has them: their own sums, and their own paths (from serve_paths' folders)."""
    prog = os.path.join(paths["rt"], PC.PROGRAM_NAME)
    model = os.path.join(paths["m"], MODEL_SHA + ".gguf")
    os.makedirs(paths["rt"], exist_ok=True)
    with open(prog, "wb") as fh:
        fh.write(program_bytes)
    return [(prog, hashlib.sha256(program_bytes).hexdigest(), "runtime_sum_wrong", "runtime_missing"),
            (model, hashlib.sha256(model_bytes).hexdigest(), "model_sum_wrong", "model_not_staged")]


def test_the_pieces_are_the_names_the_launcher_asks_for_and_the_steps_accept_them(tmp_path):
    pieces, _paths_, _api = _pieces(tmp_path)
    assert set(pieces) == set(L.ARGS_REQUIRED)
    L.build_steps(pieces)                                    # no TypeError: nothing missing


def test_the_figures_come_from_the_owners_limits_and_the_machine():
    vm = types.SimpleNamespace(available=20 * 1024 * 1024 * 1024, total=32 * 1024 * 1024 * 1024)
    f = PC.read_figures({"max_ram_gb": 8, "max_cpu_pct": 50, "reserve_ram_gb": 2}, vm=vm, logical=8)
    assert f.free_mb == 20480 and f.total_mb == 32768
    assert f.owner_cap_mb == 8192 and f.owner_cap_rate == 5000
    assert f.reserve_mb >= 2048                              # the larger of the default and the owner's reserve
    f2 = PC.read_figures({}, vm=vm, logical=8)
    assert f2.owner_cap_mb is None and f2.owner_cap_rate is None


def test_a_socket_path_too_long_is_refused_with_its_word(tmp_path):
    long_root = str(tmp_path) + "/" + "x" * 150
    pieces, _p, _a = _pieces(tmp_path, root=long_root)
    with pytest.raises(LaunchRefused) as ex:
        pieces["check_socket_length"]()
    assert ex.value.word == "socket_path_too_long"


def test_a_model_that_does_not_fit_is_refused(tmp_path):
    pieces, _p, _a = _pieces(tmp_path, figures=_figures(free_mb=100, total_mb=200, reserve_mb=1024))
    with pytest.raises(LaunchRefused) as ex:
        pieces["check_model"]()
    assert ex.value.word == "model_too_big"


def test_a_model_that_fits_is_accepted_and_the_limit_is_set(tmp_path):
    pieces, _p, _a = _pieces(tmp_path)
    pieces["check_model"]()
    pieces["check_limits"](None)                             # threads 6, share 6/8 = 7500 (no owner cap)
    assert PC.P.threads_for(8) == 6


def test_the_socket_folder_is_made_and_an_existing_one_is_no_error(tmp_path):
    pieces, paths, _a = _pieces(tmp_path)
    pieces["make_socket_folder"]()
    pieces["make_socket_folder"]()                           # made already: still fine
    assert os.path.isdir(paths["s"])


def test_the_pipe_is_made_as_a_dict_and_undo_closes_each_end_once(tmp_path):
    pieces, _p, api0 = _pieces(tmp_path)
    made = pieces["make_pipe"]()
    assert made["read"] == 101 and made["write"] == 102 and made["reader"] is not None
    state = {"pipe": made}
    pieces["undo_pipe"](state)
    pieces["undo_pipe"](state)                               # nothing left to close the second time
    assert sorted(api0.closed) == [101, 102]


_AC_FOLDER = [""]


@pytest.fixture(autouse=True)
def _links_as_lstat_sees_them(monkeypatch):
    """The rights' chain is ntpath text (Windows paths): here the links are asked of each folder, as the chain asks them."""
    from meshembed_node import win_launch_rights as RIGHTS
    monkeypatch.setattr(RIGHTS, "assert_no_links", lambda base, folders, is_link: [is_link(q) for q in folders])


def _fake_windows(monkeypatch, tmp_path):
    _AC_FOLDER[0] = os.path.join(str(tmp_path), "Packages", "moniker", "AC")
    os.makedirs(_AC_FOLDER[0], exist_ok=True)
    """The Windows-only calls of the chain: a container, its temp folder, the folder and the environment block."""
    from meshembed_node import win_launch_winapi as WA
    from meshembed_node import win_launch_env as ENV
    monkeypatch.setattr(WA, "make_profile", lambda name: (None, name, "S-1-15-2-1-2-3-4-5-6-7"))
    monkeypatch.setattr(WA, "container_folder", lambda ub, sid: _AC_FOLDER[0])
    monkeypatch.setattr(WA, "container_temp", lambda ub, sid: "C:\\Temp")
    monkeypatch.setattr(WA, "windows_dir", lambda: "C:\\Windows")
    monkeypatch.setattr(ENV, "build_env_block", lambda w, l, t: "ENVBLOCK")


def test_start_gets_the_write_end_and_the_figures_then_drops_the_write_end(tmp_path, monkeypatch):
    _fake_windows(monkeypatch, tmp_path)
    seen = {}

    def fake_start(api, cmd, env, sid, memory_mb, cpu_rate):
        seen.update(api=api, cmd=cmd, env=env, sid=sid, memory=memory_mb, cpu=cpu_rate)
        return {"job": "J", "process": "P"}
    monkeypatch.setattr(JOB, "start_in_job", fake_start)
    pieces, _p, _a = _pieces(tmp_path, figures=_figures(owner_cap_rate=5000))
    state = {}
    state["pipe"] = pieces["make_pipe"]()
    pieces["make_container"]()
    state["make_temp_env"] = pieces["make_temp_env"](state)
    pieces["check_model"]()
    pieces["check_limits"](state)
    state["make_command_line"] = pieces["make_command_line"](state)
    result = pieces["start_in_job"](state)
    assert result == {"job": "J", "process": "P"}
    assert seen["api"].write == 102 and seen["env"] == "ENVBLOCK" and seen["sid"] == "S-1-15-2-1-2-3-4-5-6-7"
    assert seen["cpu"] == 5000                               # 6 of 8 threads = 7500, lowered by the owner's 50 %
    assert seen["memory"] > 0
    assert state["pipe"]["write"] is None                    # start owns the write end from here on


def test_a_list_without_the_program_is_refused_and_nothing_is_opened(tmp_path):
    opened = []
    pieces, paths, _a = _pieces(tmp_path, files=[], open_one=lambda p: opened.append(p))
    with pytest.raises(LaunchRefused) as ex:
        pieces["open_files"]({})
    assert ex.value.word == "runtime_sum_wrong"
    assert opened == []


def test_a_list_without_the_model_is_refused_and_nothing_is_opened(tmp_path):
    opened = []
    files_only_program = _listed(_paths(str(tmp_path)))[:1]
    pieces, _p, _a = _pieces(tmp_path, files=files_only_program, open_one=lambda p: opened.append(p))
    with pytest.raises(LaunchRefused) as ex:
        pieces["open_files"]({})
    assert ex.value.word == "model_sum_wrong"
    assert opened == []


def test_the_listed_files_are_opened_with_their_sums_checked(tmp_path):
    def opener(path):
        return open(path, "rb")
    listed = _listed(_paths(str(tmp_path)))
    pieces, _p, _a = _pieces(tmp_path, files=listed, open_one=opener)
    state = {}
    pieces["open_files"](state)
    assert len(state["handles"]) == 2
    pieces["undo_files"](state)
    assert state["handles"] == []


class _Handle:
    def __init__(self, fail=False):
        self.fail, self.closed = fail, False

    def close(self):
        self.closed = True
        if self.fail:
            raise OSError("close failed")


def test_undo_files_closes_every_file_and_raises_the_first_error(tmp_path):
    pieces, _p, _a = _pieces(tmp_path)
    handles = [_Handle(), _Handle(fail=True), _Handle(), _Handle(fail=True)]
    state = {"handles": handles}
    with pytest.raises(OSError):
        pieces["undo_files"](state)
    assert all(h.closed for h in handles)                    # none left open because another close raised
    assert state["handles"] == []


def test_the_model_listed_with_another_sum_is_refused_and_nothing_is_opened(tmp_path):
    opened = []
    listed = _listed(_paths(str(tmp_path)))
    listed[1] = (listed[1][0], "cd" * 32, listed[1][2], listed[1][3])     # right path, another sum
    pieces, _p, _a = _pieces(tmp_path, files=listed, open_one=lambda p: opened.append(p))
    with pytest.raises(LaunchRefused) as ex:
        pieces["open_files"]({})
    assert ex.value.word == "model_sum_wrong"
    assert opened == []


def test_an_unread_pipe_leaves_its_read_end_open(tmp_path, monkeypatch):
    from meshembed_node import win_launch_pieces as PCm
    import threading
    monkeypatch.setattr(PCm, "PIPE_END_WAIT_S", 0.05)
    release = threading.Event()

    class _Blocking(_Api0):
        def read_output(self, h, n):
            release.wait(5)
            return b""
    api0 = _Blocking()
    pieces, _p, _a = _pieces(tmp_path, api0=api0)
    made = pieces["make_pipe"]()
    state = {"pipe": made}
    pieces["undo_pipe"](state)
    assert 102 in api0.closed and 101 not in api0.closed          # the write end closed, the read end left open, one log line
    release.set()


def test_the_limit_is_set_from_one_reading_per_check(tmp_path):
    reads = []
    figures = _figures()

    def counting():
        reads.append(1)
        return figures
    paths = _paths(str(tmp_path))
    for d in (paths["rt"], paths["m"]):
        os.makedirs(d, exist_ok=True)
    with open(os.path.join(paths["m"], MODEL_SHA + ".gguf"), "wb") as fh:
        fh.write(MODEL_BYTES)
    pieces = PC.windows_pieces(paths, counting, ctx=4096, slots=1, model_sha=MODEL_SHA, files=[], local_dir=str(tmp_path),
                               api0=_Api0(), api_for=lambda h: None, open_one=lambda p: None,
                               still_wanted=lambda: True, seconds_left=lambda: 9999, not_wanted_exc=RuntimeError,
                               output_keeper=object())
    pieces["check_model"]()
    assert len(reads) == 1                                      # the model's check reads once
    pieces["check_limits"](None)
    assert len(reads) == 2                                      # and the limit is set from one more reading, not two

