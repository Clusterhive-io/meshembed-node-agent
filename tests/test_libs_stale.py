"""OS-UPDATE-RESTARTS-AGENT (developer, 2026-12-28; design Rev 1-4, auditor-3 21:41:34Z): the sign that a running program
holds a library that was replaced on disk. Read from a /proc/<pid>/maps text, pure (the text is handed in), so the lines the
orchestrator read on M60 and the Asus (12-28 21:38Z) are the cases. Only a line that is EXECUTABLE, has an inode, and names a
library .so or .so.N under /lib or /usr/lib, marked "(deleted)", counts."""
import pytest

from meshembed_node import libs_stale as L

pytestmark = pytest.mark.unit

LIB = "7f0000000000-7f0000100000 r-xp 00000000 08:01 42   {path} (deleted)"


def _maps(*lines):
    return "\n".join(lines) + "\n"


def test_a_replaced_library_mapped_executable_under_usr_lib_is_a_sign():
    m = _maps(LIB.format(path="/usr/lib/x86_64-linux-gnu/libgomp.so.1.0.0"))
    assert L.stale_library_loaded(m) is True


def test_a_replaced_library_under_lib_is_a_sign():
    m = _maps(LIB.format(path="/lib/x86_64-linux-gnu/libc.so.6"))
    assert L.stale_library_loaded(m) is True


def test_a_plain_so_name_without_a_version_is_a_sign():
    m = _maps(LIB.format(path="/usr/lib/libfoo.so"))
    assert L.stale_library_loaded(m) is True


def test_the_shared_memory_semaphore_the_tool_also_lists_is_not_a_sign():
    m = _maps(LIB.format(path="/dev/shm/sem.abc123"))
    assert L.stale_library_loaded(m) is False


def test_dev_zero_is_not_a_sign():
    m = _maps("7f0000000000-7f0000100000 rw-s 00000000 00:05 1  /dev/zero (deleted)\n")
    assert L.stale_library_loaded(m) is False


def test_a_library_under_tmp_is_not_a_sign():
    m = _maps(LIB.format(path="/tmp/build/libx.so.1"))
    assert L.stale_library_loaded(m) is False


def test_a_replaced_file_that_is_not_mapped_executable_is_not_a_sign():
    m = _maps("7f0000000000-7f0000100000 r--p 00000000 08:01 42   /usr/lib/libgomp.so.1 (deleted)\n")
    assert L.stale_library_loaded(m) is False


def test_an_anonymous_mapping_with_no_inode_is_not_a_sign():
    m = _maps("7f0000000000-7f0000100000 r-xp 00000000 00:00 0   /usr/lib/libgomp.so.1 (deleted)\n")
    assert L.stale_library_loaded(m) is False


def test_a_memfd_is_not_a_sign():
    m = _maps("7f0000000000-7f0000100000 r-xp 00000000 00:01 9   /memfd:libx.so (deleted)\n")
    assert L.stale_library_loaded(m) is False


def test_a_deleted_text_file_that_is_not_a_library_is_not_a_sign():
    m = _maps(LIB.format(path="/usr/lib/libfoo.txt"))
    assert L.stale_library_loaded(m) is False


def test_no_deleted_line_is_not_a_sign():
    m = _maps("7f0000000000-7f0000100000 r-xp 00000000 08:01 42   /usr/lib/x86_64-linux-gnu/libgomp.so.1\n")
    assert L.stale_library_loaded(m) is False


def test_an_empty_or_garbage_text_is_not_a_sign():
    assert L.stale_library_loaded("") is False
    assert L.stale_library_loaded("not a maps line (deleted)\n") is False


def test_the_mixed_real_list_gives_the_sign_only_for_the_library_line():
    m = _maps(
        "7f0000000000-7f0000100000 rw-s 00000000 00:05 1  /dev/zero (deleted)",
        "7f0000200000-7f0000300000 rw-s 00000000 00:05 2  /dev/shm/sem.x (deleted)",
        LIB.format(path="/usr/lib/x86_64-linux-gnu/libllama.so.0.1.0"),
    )
    assert L.stale_library_loaded(m) is True


def test_a_library_under_lib64_or_usr_lib64_is_a_sign():
    # auditor-3 22:58:18Z, 3: Fedora and its kin keep their libraries in the lib64 folders
    assert L.stale_library_loaded(_maps(LIB.format(path="/usr/lib64/libstdc++.so.6.0.34"))) is True
    assert L.stale_library_loaded(_maps(LIB.format(path="/lib64/libc.so.6"))) is True
