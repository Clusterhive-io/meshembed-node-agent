"""The joining function (orchestrator 03:58:58Z; auditor-3 04:02:17Z; auditor MAIN 04:02:23Z, 04:02:34Z): every argument set, the
socket factory required, the clearing asks first, a container that cannot be asked is refused (the socket folder still cleared),
the container is derived and never made, and the clearing runs on the clock that never jumps. Windows strings with ntpath (the
rules), the Windows calls faked. Run in memory."""
import pytest

from meshembed_node import win_launch_env as ENV
from meshembed_node import win_launch_join as J
from meshembed_node import win_launch_rights as RIGHTS
from meshembed_node import win_launch_winapi as WA

pytestmark = pytest.mark.unit

FOLDER = r"C:\Users\u\AppData\Local"
SID = "S-1-15-2-1-2-3-4-5-6-7"
CF = FOLDER + r"\Packages\MeshEmbed.Serve\AC"
ABSENT = 0xABC                                                  # a test-only number for 'no profile yet'


class _Api:
    def __init__(self):
        self.closed = []

    def is_link(self, path):
        return False

    def close(self, h):
        self.closed.append(h)


class _Recorder:
    def __init__(self):
        self.calls = []

    def __call__(self, api):
        def clear_one(f, keep=(), until=None, clock=None):
            self.calls.append((f, until, clock))
            return (0, 0)
        return clear_one


@pytest.fixture
def world(monkeypatch):
    rec = _Recorder()
    monkeypatch.setattr(WA, "clear_one_for", rec)
    monkeypatch.setattr(WA, "PROFILE_NOT_THERE_CODES", frozenset({ABSENT}))
    monkeypatch.setattr(WA, "derive_container", lambda name: (None, SID))
    monkeypatch.setattr(WA, "container_folder", lambda ub, sid: CF)
    return {"rec": rec, "paths": ENV.serve_paths(FOLDER)}


def _limits():
    return {"max_ram_gb": 8, "max_cpu_pct": 50}


def _build(tmp_path, **over):
    kw = dict(api0=_Api(), api_for=lambda h: None, sock_factory=lambda p, t: None,
              look=lambda: ("none", []), open_one=lambda p: open(p, "rb"))
    kw.update(over)
    return J.build_node_launcher(str(tmp_path), _limits, lambda: 1000.0, lambda: 500.0, **kw)


def test_the_joining_function_builds_a_launcher_with_every_argument_set(tmp_path):
    L = _build(tmp_path)
    for name in ("_start_server", "_end_server", "_server_gone", "_clear", "_verify_renewal", "_look", "_release",
                 "_take", "_health", "_stop_keeping"):
        assert getattr(L, name) is not None, name


def test_the_socket_factory_is_required_and_leaving_it_out_is_a_type_error(tmp_path):
    with pytest.raises(TypeError):
        J.build_node_launcher(str(tmp_path), _limits, lambda: 1000.0, lambda: 500.0, api0=_Api(), api_for=lambda h: None,
                              look=lambda: ("none", []))


def test_the_opener_defaults_to_the_products_read_shared_opener(tmp_path, monkeypatch):
    """auditor MAIN 06:56:04Z, 1; auditor-3 06:58:47Z, 2: no argument given, and the start the joining function builds is handed
    the product's own read-shared opener, the very same function object (a catch of what make_start_server receives)."""
    from meshembed_node import win_launch_files as FILES
    seen = {}
    real = J.L.make_start_server

    def catch(**kw):
        seen["open_one"] = kw.get("open_one")
        return real(**kw)
    monkeypatch.setattr(J.L, "make_start_server", catch)
    J.build_node_launcher(str(tmp_path), _limits, lambda: 1000.0, lambda: 500.0, api0=_Api(), api_for=lambda h: None,
                          sock_factory=lambda p, t: None, look=lambda: ("none", []))
    assert seen.get("open_one") is FILES.windows_open_read_shared


def test_the_clearing_asks_first_and_clears_nothing_while_one_of_ours_runs(world):
    class _Item:
        pass
    item, released = _Item(), []
    clear = J.make_clear(world["paths"], FOLDER, _Api(), lambda: ("ours", [item]), released.append)
    with pytest.raises(RIGHTS.RightsRefused) as ex:
        clear(5.0, lambda: 1000.0, lambda: 77.0)
    assert ex.value.word == "rights_not_removed"
    assert released == [item] and world["rec"].calls == []


def test_nobody_of_ours_and_no_profile_yet_clears_the_socket_folder_only(world, monkeypatch):
    def absent(name):
        raise WA.ContainerError(ABSENT)
    monkeypatch.setattr(WA, "derive_container", absent)
    clear = J.make_clear(world["paths"], FOLDER, _Api(), lambda: ("none", []), lambda h: None)
    clear(5.0, lambda: 1000.0, lambda: 77.0)
    assert [c[0] for c in world["rec"].calls] == [world["paths"]["s"]]


def test_nobody_of_ours_with_the_profile_clears_the_socket_folder_and_the_container_folder(world):
    clear = J.make_clear(world["paths"], FOLDER, _Api(), lambda: ("none", []), lambda h: None)
    clear(5.0, lambda: 1000.0, lambda: 77.0)
    assert [c[0] for c in world["rec"].calls] == [world["paths"]["s"], CF]


def test_a_profile_that_cannot_be_asked_is_refused_and_the_socket_folder_is_still_cleared(world, monkeypatch):
    def denied(name):
        raise WA.ContainerError(0x80070005)                    # access denied: not 'no profile yet'
    monkeypatch.setattr(WA, "derive_container", denied)
    clear = J.make_clear(world["paths"], FOLDER, _Api(), lambda: ("none", []), lambda h: None)
    with pytest.raises(RIGHTS.RightsRefused) as ex:
        clear(5.0, lambda: 1000.0, lambda: 77.0)
    assert ex.value.word == "rights_not_removed"
    assert [c[0] for c in world["rec"].calls] == [world["paths"]["s"]]    # the container's folder was never touched


def test_a_container_folder_that_cannot_be_asked_is_refused_the_same_way(world, monkeypatch):
    def denied(ub, sid):
        raise OSError("GetAppContainerFolderPath")
    monkeypatch.setattr(WA, "container_folder", denied)
    clear = J.make_clear(world["paths"], FOLDER, _Api(), lambda: ("none", []), lambda h: None)
    with pytest.raises(RIGHTS.RightsRefused):
        clear(5.0, lambda: 1000.0, lambda: 77.0)
    assert [c[0] for c in world["rec"].calls] == [world["paths"]["s"]]


def test_the_budget_runs_on_the_clock_that_never_jumps_not_on_the_time_of_day(world):
    mono = lambda: 77.0
    clear = J.make_clear(world["paths"], FOLDER, _Api(), lambda: ("none", []), lambda h: None)
    clear(5.0, lambda: 1000.0, mono)                             # time of day 1000, monotonic 77
    first = world["rec"].calls[0]
    assert first[1] == 82.0                                      # until = mono + budget
    assert first[2] is mono                                      # the clock handed on is the monotonic one


def test_no_profile_named_at_the_second_question_clears_the_socket_folder_only(world, monkeypatch):
    """auditor-3 04:05:00Z, auditor MAIN 04:05:05Z: the number is asked at both calls, not only the first."""
    def absent(ub, sid):
        raise WA.ContainerError(ABSENT)
    monkeypatch.setattr(WA, "container_folder", absent)
    clear = J.make_clear(world["paths"], FOLDER, _Api(), lambda: ("none", []), lambda h: None)
    clear(5.0, lambda: 1000.0, lambda: 77.0)
    assert [c[0] for c in world["rec"].calls] == [world["paths"]["s"]]

