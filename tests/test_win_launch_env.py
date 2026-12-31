"""The Windows launcher's first piece: the environment block and the socket path (pure; runs on any machine)."""
import pytest

from meshembed_node import win_launch_env as W

pytestmark = pytest.mark.unit

WIN = "C:\\Windows"
LOCAL = "C:\\Users\\owner\\AppData\\Local"
SERVER = "C:\\Users\\owner\\AppData\\Local\\Packages\\meshembed.srv.1\\AC\\Temp"


def _entries(block: str) -> dict:
    return dict(e.split("=", 1) for e in block.split("\0") if e)


def test_the_block_has_exactly_the_listed_names():
    assert set(_entries(W.build_env_block(WIN, LOCAL, SERVER))) == set(W.ENV_LIST)


def test_every_value_comes_from_the_windows_folder_and_the_server_folder_only():
    entries = _entries(W.build_env_block("D:\\WinSys", LOCAL, SERVER))
    assert entries["SystemRoot"] == "D:\\WinSys" and entries["SystemDrive"] == "D:"
    assert entries["PATH"] == "D:\\WinSys\\System32;D:\\WinSys"
    assert entries["ComSpec"] == "D:\\WinSys\\System32\\cmd.exe"
    assert entries["PATHEXT"] == ".COM;.EXE"
    assert entries["TEMP"] == entries["TMP"] == SERVER and entries["LOCALAPPDATA"] == LOCAL


def test_a_made_up_system_root_of_the_owner_does_not_appear(monkeypatch):
    monkeypatch.setenv("SystemRoot", "C:\\owner\\evil")
    monkeypatch.setenv("ComSpec", "C:\\owner\\evil\\cmd.exe")
    monkeypatch.setenv("PATH", "C:\\owner\\bin")
    monkeypatch.setenv("MESHEMBED_TEST_SECRET", "made-up-secret")
    block = W.build_env_block(WIN, LOCAL, SERVER)
    assert "evil" not in block and "made-up-secret" not in block and "C:\\owner\\bin" not in block
    assert _entries(block)["LOCALAPPDATA"] == LOCAL
    assert _entries(block)["SystemRoot"] == WIN


def test_the_block_is_sorted_by_capitals_and_ends_with_a_double_nul():
    block = W.build_env_block(WIN, LOCAL, SERVER)
    names = [e.split("=", 1)[0] for e in block.split("\0") if e]
    assert names == sorted(names, key=str.upper)
    assert block.endswith("\0\0")


@pytest.mark.parametrize("bad", ["", "\\Windows", "Windows", "C:Windows", "C:\\Win\0dows"])
def test_a_windows_folder_without_a_drive_letter_or_with_a_nul_is_refused(bad):
    with pytest.raises(W.EnvironmentNotClean) as ex:
        W.build_env_block(bad, LOCAL, SERVER)
    assert str(ex.value).startswith("environment_not_clean")


@pytest.mark.parametrize("bad", ["", "C:\\t\0SECRET=1"])
def test_an_empty_or_nul_server_folder_is_refused(bad):
    with pytest.raises(W.EnvironmentNotClean):
        W.build_env_block(WIN, LOCAL, bad)


def test_the_socket_path_limit_counts_bytes_not_characters():
    assert W.socket_path_ok("x" * 107) is True
    assert W.socket_path_ok("x" * 108) is False
    accented = "é" * 60 + "x" * 44                  # 104 characters, 164 bytes in UTF-8
    assert len(accented) == 104 and W.socket_path_ok(accented) is False
    assert W.socket_path_ok("é" * 40 + "x" * 20) is True   # 60 characters, 100 bytes


def test_a_name_utf8_cannot_write_is_false_not_a_crash():
    assert W.socket_path_ok("C:\\\udc80x") is False
