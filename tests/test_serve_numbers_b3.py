"""Piece b3 on Linux: the one number store (a used plan refused by the pre-check AND by the take, on the same file), the start rate
before the first sum, and a wrong sum of the model takes its name out of m. Real files; the launcher is a stand-in for the platform."""
import hashlib
import os
from pathlib import Path

import pytest

from meshembed_node import serve_launch as SL
from meshembed_node import serve_plan as SP
from meshembed_node import win_launch_pieces as PC
from meshembed_node import win_launcher as L
from meshembed_node.split_plan_verify import NonceStore
from meshembed_node.win_launch_plan import LaunchRefused
from meshembed_node.win_serve_platform import ReadOnlyNonces, WinServePlatform, number_writer
from test_serve_mvp import NOW, _key, _plan

pytestmark = pytest.mark.unit


class FakeLauncher:
    def __init__(self):
        self.calls = []

    def start(self, plan, flag):
        self.calls.append(plan["plan_id"])

    def shown(self):
        return {"last": None}


def _platform(store, trust, launcher):
    return WinServePlatform(launcher, "node-a", nonces_view=ReadOnlyNonces(store),
                            verify=lambda env, nonces, now: SP.verify_serve_plan(env, "node-a", now=NOW, nonces=nonces,
                                                                                 trusted=trust))


def test_a_used_plan_is_refused_by_the_pre_check_and_by_the_take_on_the_same_store(tmp_path):
    _, trust = _key()
    store = NonceStore(tmp_path / "state" / "serve-plan-nonces.json")
    fl = FakeLauncher()
    plat = _platform(store, trust, fl)
    env = _plan(nonce="n-used", plan_id="sv-used", expires_at=NOW + 3600)
    plat.start(env)                                                # the first use: the pre-check passes
    assert fl.calls == ["sv-used"]
    take = number_writer(store, clock=lambda: NOW)
    take(env["plan"], "start")                                     # the take writes the number (as the worker's take does)
    plat.start(env)                                                # the second use: refused by the pre-check, on the same store
    assert fl.calls == ["sv-used"]
    assert plat.last_result()["result"] == "refused:plan_replayed"
    with pytest.raises(RuntimeError, match="plan_replayed"):       # and the take refuses it too
        take(env["plan"], "start")


def test_the_pre_check_never_writes_the_store(tmp_path):
    _, trust = _key()
    store = NonceStore(tmp_path / "state" / "serve-plan-nonces.json")
    fl = FakeLauncher()
    plat = _platform(store, trust, fl)
    plat.start(_plan(nonce="n-fresh", plan_id="sv-fresh", expires_at=NOW + 3600))
    assert fl.calls == ["sv-fresh"]
    assert not (tmp_path / "state").exists()                       # the pre-check wrote nothing: no folder, no file


def test_take_and_read_share_one_path(tmp_path):
    state = tmp_path / "state"
    take = L.take_number_for(str(state))
    take({"nonce": "n-shared", "expires_at": NOW + 3600}, "start")
    assert (state / "serve-plan-nonces.json").is_file()
    assert ReadOnlyNonces(L.nonce_store_for(str(state))).seen("n-shared", NOW) is True
    assert L.nonce_store_for(str(state)).path == state / "serve-plan-nonces.json"


def test_the_start_rate_says_the_wait_and_the_interval_is_the_linux_one(tmp_path):
    from meshembed_node.win_launch_rate import START_MIN_INTERVAL_S, StartRate
    assert START_MIN_INTERVAL_S == SL.START_MIN_INTERVAL_S          # one interval on both systems
    rate = StartRate(str(tmp_path / "state"))
    assert rate.wait_left(1000.0) == 0.0                           # nothing stamped: may go
    rate.stamp(1000.0)
    assert rate.wait_left(1046.0) == pytest.approx(14.0)          # 46 s after the stamp: 14 s to wait
    assert rate.wait_left(1000.0 + START_MIN_INTERVAL_S) == 0.0   # a minute later: may go


class _Api0:
    def owner_user_sid(self):
        return "S-1-5-21-1-2-3-1001"

    def close(self, h):
        pass

    def is_link(self, p):
        return False


def test_a_wrong_sum_of_the_model_takes_its_name_out_of_m(tmp_path):
    root = str(tmp_path)
    paths = {"base": root, "rt": os.path.join(root, "rt"), "m": os.path.join(root, "m"),
             "s": os.path.join(root, "s"), "socket": os.path.join(root, "s", "c.sock")}
    for d in (paths["rt"], paths["m"], paths["s"]):
        os.makedirs(d, exist_ok=True)
    program_bytes = b"the program"
    program = os.path.join(paths["rt"], PC.PROGRAM_NAME)
    Path(program).write_bytes(program_bytes)
    wanted = "a" * 64
    model_file = os.path.join(paths["m"], wanted + ".gguf")
    Path(model_file).write_bytes(b"not the bytes of that sum")          # a name in m whose sum is wrong
    files = [(program, hashlib.sha256(program_bytes).hexdigest(), "runtime_sum_wrong", "runtime_not_staged"),
             (model_file, wanted, "model_sum_wrong", "model_not_staged")]
    pieces = PC.windows_pieces(paths, lambda: None, ctx=4096, slots=1, model_sha=wanted, files=files, local_dir=root,
                               api0=_Api0(), api_for=lambda h: None, open_one=lambda p: open(p, "rb"),
                               still_wanted=lambda: True, seconds_left=lambda: 9999, not_wanted_exc=RuntimeError,
                               output_keeper=object())
    with pytest.raises(LaunchRefused) as ex:
        pieces["open_files"]({})
    assert ex.value.word == "model_sum_wrong"
    assert not os.path.exists(model_file)                           # the wrong name in m is gone; the next stage lays it anew
    assert Path(program).read_bytes() == program_bytes              # the program is untouched
