"""start_server step 6 (half page rev 2, 0222e2b4cac9, and the addenda): the files are opened FIRST, read for reading only
(the open itself is a Windows call handed in), the sum is read THROUGH THE SAME handle, the handles are kept until the server
is seen gone, and the program's folder holds no file that is not on the list (an extra file = runtime_sum_wrong).
Pure: the opener is injected; tests use fake files."""
import hashlib
from typing import Callable, Dict, List, Tuple

from meshembed_node.win_launch_plan import LaunchRefused

SUM_WRONG_DETAIL = "the sum of a file is not the one on the list"     # the detail of a digest that differs (b3 reads it by name)

RUNTIME_WORD = "runtime_sum_wrong"
MODEL_WORD = "model_sum_wrong"
MODEL_MISSING = "model_not_staged"


def open_and_sum(opener: Callable[[str], object], path: str, expected_sha: str, word: str,
                 missing_word: str, checkpoint: Callable[[], None] = lambda: None) -> Tuple[object, str]:
    """Open once; read the whole file through that handle; the sum must equal the expected one. Returns (handle, sum).
    A file that cannot be opened is the word of its sum (it could not be proved). The handle is returned open: the
    caller keeps it until the server is seen gone (auditor-3 21:49:15Z)."""
    try:
        handle = opener(path)
    except FileNotFoundError:
        raise LaunchRefused(missing_word, "the file is not staged")         # a missing model is model_not_staged (auditor MAIN 22:58:31Z, 2)
    except OSError:
        raise LaunchRefused(word, "a file of the server could not be opened")
    h = hashlib.sha256()
    try:
        while True:
            checkpoint()                                                    # still wanted and the time, at each MiB (auditor MAIN 23:01:57Z, 1)
            chunk = handle.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    except OSError:
        handle.close()
        raise LaunchRefused(word, "a file of the server could not be read")
    except BaseException:
        handle.close()                                                      # every other way out closes the handle too; nothing else is caught
        raise
    digest = h.hexdigest()
    if digest != expected_sha:
        handle.close()
        raise LaunchRefused(word, SUM_WRONG_DETAIL)
    return handle, digest


def check_folder(listing: List[str], expected: Dict[str, str], folders: frozenset = frozenset()) -> None:
    """Every file of the list is there, and nothing else: no extra file, and no folder inside (Windows compares names
    without case, so the comparison is in small letters; auditor MAIN 22:58:31Z, 3)."""
    names = {n.casefold() for n in listing}
    want = {n.casefold() for n in expected}
    if names != want or any(f.casefold() in names for f in folders):
        raise LaunchRefused(RUNTIME_WORD, "the program's folder does not hold exactly the files of its list")


PLAN_MIN_LEFT_S = 60                # the plan's time asked again before the process is made (auditor-3 22:54:12Z, 7; MIN_REMAINING_S)


def open_all(items, open_one: Callable[[str], object], still_wanted: Callable[[], bool], seconds_left: Callable[[], float],
             not_wanted_exc: type) -> List[object]:
    """Opens and sums every file of the list (path, expected sha, word). `still_wanted` and the plan's time are asked at each
    piece; a stop raises not_wanted_exc (the caller's NotWanted). On ANY way out other than success, every handle opened so far
    is closed, each once (auditor-3 23:00:08Z, 1): the leak would sit here, not in one file."""
    handles: List[object] = []

    def checkpoint():
        if not still_wanted():
            raise not_wanted_exc()
        if seconds_left() < PLAN_MIN_LEFT_S:
            raise LaunchRefused("plan_expires_too_soon", "the plan has less than a minute left")
    try:
        for path, expected_sha, word, missing_word in items:
            checkpoint()
            try:
                handle, _ = open_and_sum(open_one, path, expected_sha, word, missing_word, checkpoint)
            except LaunchRefused as ex:
                ex.path = path                                  # which file of the list refused (the model's wrong sum, b3)
                raise
            handles.append(handle)
        return handles
    except BaseException:
        for h in handles:
            try:
                h.close()
            except Exception:                                  # noqa: BLE001 -- each handle is closed once; a failure here is not a reason to stop closing
                pass
        raise


def windows_open_read_shared(path: str):
    """The Windows opener (ctypes, run on Windows only; the rows job tests it): CreateFileW with GENERIC_READ and FILE_SHARE_READ
    alone (writing, renaming and deleting are refused while it is open), not inheritable; then a Python file from the handle.
    Python's own open() shares writes too, so it is not used here (auditor-3 23:00:08Z, 4)."""
    import ctypes
    import msvcrt
    import os
    GENERIC_READ = 0x80000000
    FILE_SHARE_READ = 0x00000001
    OPEN_EXISTING = 3
    FILE_ATTRIBUTE_NORMAL = 0x80
    INVALID = ctypes.c_void_p(-1).value
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    create = k32.CreateFileW
    create.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32,
                       ctypes.c_uint32, ctypes.c_void_p]
    create.restype = ctypes.c_void_p
    k32.CloseHandle.argtypes = [ctypes.c_void_p]
    k32.CloseHandle.restype = ctypes.c_int
    h = create(path, GENERIC_READ, FILE_SHARE_READ, None, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, None)
    if h is None or h == INVALID:
        err = ctypes.get_last_error()
        if err == 2 or err == 3:                               # ERROR_FILE_NOT_FOUND / ERROR_PATH_NOT_FOUND
            raise FileNotFoundError(path)
        raise OSError(err, "the file could not be opened")
    try:
        fd = msvcrt.open_osfhandle(h, os.O_RDONLY | os.O_BINARY)
    except BaseException:
        k32.CloseHandle(ctypes.c_void_p(h))                                 # the handle is closed on this way too
        raise
    try:
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)                                                        # the number, closed (it owns the handle now)
        raise
