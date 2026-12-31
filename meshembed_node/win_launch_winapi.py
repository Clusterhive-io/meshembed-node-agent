"""The Windows launcher, fourth piece (developer2, 2026-12-27): the real Windows calls behind win_launch_job.Api.

Windows only: nothing here is called on another system (the module loads everywhere; the calls need Windows). The calls and
structures are those of the helper certified on Windows Server 2022 and Windows 11 (win_c0_trial_safe.py, GO 6f471879). Every
read-back is taken from the object itself: the job's flags and limits (QueryInformationJobObject), the process's token (its
AppContainer SID), IsProcessInJob, the thread's suspend count on resume. A call that fails raises OSError; the job module
turns it into that step's word.
"""
from __future__ import annotations

import ctypes
import ntpath
import os
import stat
import subprocess
import sys
from ctypes import wintypes

from meshembed_node import win_launch_rights as RIGHTS
from meshembed_node.win_launch_rights import RightsRefused, long_path
from typing import Any, Dict, List, Optional, Tuple

JOB_BREAKAWAY_OK, JOB_SILENT_BREAKAWAY_OK = 0x800, 0x1000
JOB_PROC_MEM, JOB_ACTIVE, JOB_KILL = 0x100, 0x8, 0x2000
CPU_ENABLE = 0x1
CPU_HARD = 0x4
CREATE_SUSPENDED, CREATE_BELOW_NORMAL, CREATE_NO_WINDOW = 0x4, 0x4000, 0x08000000
CREATE_UNICODE_ENV, EXTENDED_STARTUPINFO = 0x400, 0x80000
PROC_ATTR_SECURITY_CAPABILITIES, PROC_ATTR_HANDLE_LIST = 0x00020009, 0x00020002
TOKEN_QUERY, TOKEN_APPCONTAINER_SID, TOKEN_USER = 0x0008, 31, 1
HANDLE_FLAG_INHERIT = 0x1
ERROR_BROKEN_PIPE, STILL_ACTIVE = 109, 259
STARTF_USESTDHANDLES = 0x100
PROC_ATTR_HANDLE_LIST_COUNT = 2                   # the security capabilities and the handle list


class _SECATTR(ctypes.Structure):
    _fields_ = [("nLength", wintypes.DWORD), ("lpSecurityDescriptor", ctypes.c_void_p), ("bInheritHandle", wintypes.BOOL)]


class _BASIC(ctypes.Structure):
    _fields_ = [("pu", ctypes.c_longlong), ("ju", ctypes.c_longlong), ("flags", wintypes.DWORD),
                ("minws", ctypes.c_size_t), ("maxws", ctypes.c_size_t), ("active", wintypes.DWORD),
                ("aff", ctypes.c_size_t), ("prio", wintypes.DWORD), ("sched", wintypes.DWORD)]


class _IO(ctypes.Structure):
    _fields_ = [(n, ctypes.c_ulonglong) for n in ("r", "w", "o", "rb", "wb", "ob")]


class _EXT(ctypes.Structure):
    _fields_ = [("basic", _BASIC), ("io", _IO), ("proc_mem", ctypes.c_size_t), ("job_mem", ctypes.c_size_t),
                ("peak_proc", ctypes.c_size_t), ("peak_job", ctypes.c_size_t)]


class _CPU(ctypes.Structure):
    _fields_ = [("flags", wintypes.DWORD), ("rate", wintypes.DWORD)]


class _SI(ctypes.Structure):
    _fields_ = [("cb", wintypes.DWORD), ("r1", wintypes.LPWSTR), ("desk", wintypes.LPWSTR), ("title", wintypes.LPWSTR),
                ("x", wintypes.DWORD), ("y", wintypes.DWORD), ("xs", wintypes.DWORD), ("ys", wintypes.DWORD),
                ("xc", wintypes.DWORD), ("yc", wintypes.DWORD), ("fill", wintypes.DWORD), ("flags", wintypes.DWORD),
                ("show", wintypes.WORD), ("r2", wintypes.WORD), ("r3", ctypes.c_void_p),
                ("hin", wintypes.HANDLE), ("hout", wintypes.HANDLE), ("herr", wintypes.HANDLE)]


class _SIEX(ctypes.Structure):
    _fields_ = [("StartupInfo", _SI), ("lpAttributeList", ctypes.c_void_p)]


class _PI(ctypes.Structure):
    _fields_ = [("hProcess", wintypes.HANDLE), ("hThread", wintypes.HANDLE), ("pid", wintypes.DWORD), ("tid", wintypes.DWORD)]


class _SC(ctypes.Structure):
    _fields_ = [("AppContainerSid", ctypes.c_void_p), ("Capabilities", ctypes.c_void_p),
                ("CapabilityCount", wintypes.DWORD), ("Reserved", wintypes.DWORD)]


class _TokenInfo(ctypes.Structure):
    _fields_ = [("AppContainerSid", ctypes.c_void_p)]


class Proc:
    """A created, suspended process: its process and thread handles (the caller owns both; the job module closes them)."""

    def __init__(self, process_handle: Any, thread_handle: Any, pid: int) -> None:
        self.process_handle = process_handle
        self.thread_handle = thread_handle
        self.pid = pid


class WinApi:
    """The Api of win_launch_job, over kernel32 and advapi32. The env block is built by win_launch_env (never the owner's)."""

    def __init__(self, output_handle: Any = None) -> None:
        """output_handle: the write end of the server's output pipe (inheritable); the server's stdout and stderr, and the only
        handle it inherits. None: the server gets no standard output at all (it cannot write to a console)."""
        self.output_handle = output_handle
        if sys.platform != "win32":
            raise OSError("the launcher's Windows calls run on Windows only")
        self.k = ctypes.WinDLL("kernel32", use_last_error=True)
        self.a = ctypes.WinDLL("advapi32", use_last_error=True)
        H = wintypes.HANDLE
        k, a = self.k, self.a
        k.CloseHandle.argtypes = [H]
        k.CloseHandle.restype = wintypes.BOOL
        k.CreateJobObjectW.restype = H
        k.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
        k.SetInformationJobObject.argtypes = [H, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
        k.SetInformationJobObject.restype = wintypes.BOOL
        k.QueryInformationJobObject.argtypes = [H, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p]
        k.QueryInformationJobObject.restype = wintypes.BOOL
        k.AssignProcessToJobObject.argtypes = [H, H]
        k.AssignProcessToJobObject.restype = wintypes.BOOL
        k.IsProcessInJob.argtypes = [H, H, ctypes.POINTER(wintypes.BOOL)]
        k.IsProcessInJob.restype = wintypes.BOOL
        k.ResumeThread.argtypes = [H]
        k.ResumeThread.restype = wintypes.DWORD
        k.WaitForSingleObject.argtypes = [H, wintypes.DWORD]
        k.WaitForSingleObject.restype = wintypes.DWORD
        k.TerminateProcess.argtypes = [H, wintypes.UINT]
        k.TerminateProcess.restype = wintypes.BOOL
        k.GetCurrentProcess.restype = H
        k.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k.OpenProcess.restype = H
        k.InitializeProcThreadAttributeList.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
                                                        ctypes.POINTER(ctypes.c_size_t)]
        k.InitializeProcThreadAttributeList.restype = wintypes.BOOL
        k.UpdateProcThreadAttribute.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.c_size_t, ctypes.c_void_p,
                                                ctypes.c_size_t, ctypes.c_void_p, ctypes.c_void_p]
        k.UpdateProcThreadAttribute.restype = wintypes.BOOL
        k.GetExitCodeProcess.argtypes = [H, ctypes.POINTER(wintypes.DWORD)]
        k.GetExitCodeProcess.restype = wintypes.BOOL
        k.GetPriorityClass.argtypes = [H]
        k.GetPriorityClass.restype = wintypes.DWORD
        k.DeleteProcThreadAttributeList.argtypes = [ctypes.c_void_p]
        k.CreateProcessW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.c_void_p, ctypes.c_void_p, wintypes.BOOL,
                                     wintypes.DWORD, ctypes.c_void_p, wintypes.LPCWSTR, ctypes.c_void_p, ctypes.c_void_p]
        k.CreateProcessW.restype = wintypes.BOOL
        k.LocalFree.argtypes = [ctypes.c_void_p]
        a.OpenProcessToken.argtypes = [H, wintypes.DWORD, ctypes.POINTER(H)]
        a.OpenProcessToken.restype = wintypes.BOOL
        a.GetTokenInformation.argtypes = [H, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        a.GetTokenInformation.restype = wintypes.BOOL
        a.ConvertStringSidToSidW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
        a.ConvertStringSidToSidW.restype = wintypes.BOOL
        a.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
        a.ConvertSidToStringSidW.restype = wintypes.BOOL
        a.GetNamedSecurityInfoW.argtypes = [wintypes.LPWSTR, ctypes.c_int, wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p,
                                            ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
        a.GetNamedSecurityInfoW.restype = wintypes.DWORD
        a.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
                                                                           ctypes.POINTER(wintypes.LPWSTR), ctypes.c_void_p]
        a.ConvertSecurityDescriptorToStringSecurityDescriptorW.restype = wintypes.BOOL
        k.CreatePipe.argtypes = [ctypes.POINTER(H), ctypes.POINTER(H), ctypes.c_void_p, wintypes.DWORD]
        k.CreatePipe.restype = wintypes.BOOL
        k.SetHandleInformation.argtypes = [H, wintypes.DWORD, wintypes.DWORD]
        k.SetHandleInformation.restype = wintypes.BOOL
        k.ReadFile.argtypes = [H, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
        k.ReadFile.restype = wintypes.BOOL

    # ---- the job
    def create_job(self) -> Any:
        h = self.k.CreateJobObjectW(None, None)
        if not h:
            raise OSError(f"CreateJobObject {ctypes.get_last_error()}")
        return h

    def set_basic_limits(self, job: Any, memory_mb: int) -> None:
        """The per-process committed memory limit (JOB_OBJECT_LIMIT_PROCESS_MEMORY), one process, kill on close, no breakaway.
        MB = 1,048,576 bytes, both here and in the read back."""
        e = _EXT()
        e.basic.flags = JOB_KILL | JOB_PROC_MEM | JOB_ACTIVE
        e.basic.active = 1
        e.proc_mem = memory_mb * 1024 * 1024
        if not self.k.SetInformationJobObject(job, 9, ctypes.byref(e), ctypes.sizeof(e)):
            raise OSError(f"SetInformationJobObject limits {ctypes.get_last_error()}")

    def set_cpu_limit(self, job: Any, cpu_rate: int) -> None:
        """The processor share as a hard cap: enabled and hard flags, the rate in 1/100 of a percent."""
        c = _CPU(flags=CPU_ENABLE | CPU_HARD, rate=cpu_rate)
        if not self.k.SetInformationJobObject(job, 15, ctypes.byref(c), ctypes.sizeof(c)):
            raise OSError(f"SetInformationJobObject processor {ctypes.get_last_error()}")

    def read_limits(self, job: Any) -> Dict[str, Any]:
        e = _EXT()
        if not self.k.QueryInformationJobObject(job, 9, ctypes.byref(e), ctypes.sizeof(e), None):
            raise OSError(f"QueryInformationJobObject limits {ctypes.get_last_error()}")
        c = _CPU()
        if not self.k.QueryInformationJobObject(job, 15, ctypes.byref(c), ctypes.sizeof(c), None):
            raise OSError(f"QueryInformationJobObject processor {ctypes.get_last_error()}")
        f = e.basic.flags
        return {
            "memory_mb": int(e.proc_mem // (1024 * 1024)),
            "peak_job_mb": int(e.peak_job // (1024 * 1024)),       # PeakJobMemoryUsed: the job's own count (auditor-3 07:38:23Z)
            "one_process": bool(f & JOB_ACTIVE) and e.basic.active == 1,
            "kill_on_close": bool(f & JOB_KILL),
            "breakaway": bool(f & (JOB_BREAKAWAY_OK | JOB_SILENT_BREAKAWAY_OK)),
            "cpu_enabled": bool(c.flags & CPU_ENABLE),
            "cpu_hard": bool(c.flags & CPU_HARD),
            "cpu_rate": int(c.rate),
        }

    # ---- the rights, read back from the security descriptor as SDDL (numbers in every language)
    def read_sddl(self, path: str) -> str:
        """The DACL of a file or folder as SDDL text. Raises OSError when it cannot be read (never an empty answer)."""
        sd = ctypes.c_void_p()
        if self.a.GetNamedSecurityInfoW(path, 1, 0x4, None, None, None, None, ctypes.byref(sd)) != 0:   # SE_FILE_OBJECT, DACL
            raise OSError(f"GetNamedSecurityInfo {ctypes.get_last_error()}")
        try:
            text = wintypes.LPWSTR()
            if not self.a.ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, 0x4, ctypes.byref(text), None):
                raise OSError(f"ConvertSecurityDescriptorToString {ctypes.get_last_error()}")
            try:
                return text.value or ""
            finally:
                self.k.LocalFree(text)
        finally:
            self.k.LocalFree(sd)

    # ---- the output pipe: the read end stays with the launcher, the write end is the server's standard output
    def make_output_pipe(self) -> Any:
        """(read_handle, write_handle). NEITHER end is inheritable now; the write end is made inheritable only for the start
        (create_suspended), and the start closes it on every way out. The read end is never inheritable."""
        sa = _SECATTR(nLength=ctypes.sizeof(_SECATTR), lpSecurityDescriptor=None, bInheritHandle=False)
        rd, wr = wintypes.HANDLE(), wintypes.HANDLE()
        if not self.k.CreatePipe(ctypes.byref(rd), ctypes.byref(wr), ctypes.byref(sa), 0):
            raise OSError(f"CreatePipe {ctypes.get_last_error()}")
        return rd, wr

    def read_output(self, read_handle: Any, max_bytes: int = 4096) -> bytes:
        """What the pipe holds, up to max_bytes. b'' ONLY at the end of the pipe (the server is gone: broken pipe); any other
        failure raises, so a reader that gave up is never taken for a finished server."""
        buf = ctypes.create_string_buffer(max_bytes)
        n = wintypes.DWORD(0)
        if not self.k.ReadFile(read_handle, buf, max_bytes, ctypes.byref(n), None):
            err = ctypes.get_last_error()
            if err == ERROR_BROKEN_PIPE:
                return b""
            raise OSError(f"ReadFile {err}")
        return buf.raw[: n.value]

    # ---- the process
    def create_suspended(self, cmd: List[str], env_block: str, container_sid: str) -> Optional[Proc]:
        """cmd[0] is the program's FULL path (a drive letter and a folder), given as the application name, and the start folder
        is that program's own folder; the command line is quoted by subprocess.list2cmdline (quotes and trailing backslashes).
        The output's write end is consumed here: made inheritable for the start only, and closed on every way out."""
        out = self.output_handle
        self.output_handle = None
        try:
            return self._create(cmd, env_block, container_sid, out)
        finally:
            if out:
                self.k.CloseHandle(out)              # the launcher keeps no copy: the reader sees the end when the server is gone

    def _create(self, cmd, env_block, container_sid, out):
        if not cmd or not (len(cmd[0]) > 3 and cmd[0][1:3] == ":\\") or not ntpath.isabs(cmd[0]):
            raise OSError("the program is not given by its full path")
        start_folder = ntpath.dirname(cmd[0])
        psid = ctypes.c_void_p()
        if not self.a.ConvertStringSidToSidW(container_sid, ctypes.byref(psid)):
            raise OSError(f"ConvertStringSidToSid {ctypes.get_last_error()}")
        try:
            if out and not self.k.SetHandleInformation(out, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT):
                raise OSError(f"SetHandleInformation output {ctypes.get_last_error()}")
            sc = _SC(AppContainerSid=psid.value, Capabilities=None, CapabilityCount=0, Reserved=0)
            inherit = [out] if out else []
            count = PROC_ATTR_HANDLE_LIST_COUNT if inherit else 1      # no handle list when nothing is inherited
            harr = (ctypes.c_void_p * len(inherit))(*inherit) if inherit else None
            size = ctypes.c_size_t(0)
            self.k.InitializeProcThreadAttributeList(None, count, 0, ctypes.byref(size))
            attrs = ctypes.create_string_buffer(size.value)
            if not self.k.InitializeProcThreadAttributeList(attrs, count, 0, ctypes.byref(size)):
                raise OSError(f"InitializeProcThreadAttributeList {ctypes.get_last_error()}")
            try:
                if not self.k.UpdateProcThreadAttribute(attrs, 0, PROC_ATTR_SECURITY_CAPABILITIES, ctypes.byref(sc),
                                                        ctypes.sizeof(sc), None, None):
                    raise OSError(f"UpdateProcThreadAttribute container {ctypes.get_last_error()}")
                if inherit and not self.k.UpdateProcThreadAttribute(attrs, 0, PROC_ATTR_HANDLE_LIST, harr,
                                                                    ctypes.sizeof(harr), None, None):
                    raise OSError(f"UpdateProcThreadAttribute handle list {ctypes.get_last_error()}")
                si = _SIEX()
                si.StartupInfo.cb = ctypes.sizeof(si)
                if out:
                    si.StartupInfo.flags = STARTF_USESTDHANDLES
                    si.StartupInfo.hout = out
                    si.StartupInfo.herr = out
                si.lpAttributeList = ctypes.addressof(attrs)
                buf = ctypes.create_unicode_buffer(subprocess.list2cmdline(cmd))
                envb = (ctypes.c_wchar * len(env_block))(*env_block)
                pi = _PI()
                flags = CREATE_SUSPENDED | CREATE_BELOW_NORMAL | CREATE_NO_WINDOW | CREATE_UNICODE_ENV | EXTENDED_STARTUPINFO
                if not self.k.CreateProcessW(cmd[0], buf, None, None, bool(inherit), flags, envb, start_folder,
                                             ctypes.byref(si), ctypes.byref(pi)):
                    err = ctypes.get_last_error()
                    failure = OSError(f"CreateProcessW {err}")
                    failure.winerror = err                 # read by win_launch_job.create_word (1260/4551/225/226 = blocked_by_policy)
                    raise failure
                return Proc(pi.hProcess, pi.hThread, pi.pid)
            finally:
                self.k.DeleteProcThreadAttributeList(attrs)
        finally:
            self.k.LocalFree(psid)

    def container_of(self, proc: Proc) -> Optional[str]:
        """The AppContainer SID the process's OWN token carries, as text; None when it is not in a container."""
        tok = wintypes.HANDLE()
        if not self.a.OpenProcessToken(proc.process_handle, TOKEN_QUERY, ctypes.byref(tok)):
            raise OSError(f"OpenProcessToken {ctypes.get_last_error()}")
        try:
            need = wintypes.DWORD(0)
            self.a.GetTokenInformation(tok, TOKEN_APPCONTAINER_SID, None, 0, ctypes.byref(need))
            buf = ctypes.create_string_buffer(max(need.value, ctypes.sizeof(_TokenInfo)))
            if not self.a.GetTokenInformation(tok, TOKEN_APPCONTAINER_SID, buf, need, ctypes.byref(need)):
                raise OSError(f"GetTokenInformation {ctypes.get_last_error()}")
            info = _TokenInfo.from_buffer_copy(buf.raw[:ctypes.sizeof(_TokenInfo)])
            if not info.AppContainerSid:
                return None
            text = wintypes.LPWSTR()
            if not self.a.ConvertSidToStringSidW(info.AppContainerSid, ctypes.byref(text)):
                raise OSError(f"ConvertSidToStringSid {ctypes.get_last_error()}")
            try:
                return text.value
            finally:
                self.k.LocalFree(text)
        finally:
            self.k.CloseHandle(tok)

    def exit_code(self, proc: Proc) -> Optional[int]:
        """The exit code once the process has ended. None ONLY while it still runs (STILL_ACTIVE is not a code).
        A code that cannot be read raises: it is never taken for 'still running' or for a code."""
        code = wintypes.DWORD()
        if not self.k.GetExitCodeProcess(proc.process_handle, ctypes.byref(code)):
            raise OSError(f"GetExitCodeProcess {ctypes.get_last_error()}")
        if int(code.value) == STILL_ACTIVE:
            return None
        return int(code.value)

    def release_output(self) -> None:
        """Closes the output's write end when the start never got to create the process (a refused limit before it)."""
        out, self.output_handle = self.output_handle, None
        if out:
            self.k.CloseHandle(out)

    def owner_user_sid(self) -> str:
        """The SID of the user this agent runs as, read from its own token (a number, never a name)."""
        tok = wintypes.HANDLE()
        if not self.a.OpenProcessToken(self.k.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(tok)):
            raise OSError(f"OpenProcessToken {ctypes.get_last_error()}")
        try:
            need = wintypes.DWORD(0)
            self.a.GetTokenInformation(tok, TOKEN_USER, None, 0, ctypes.byref(need))
            buf = ctypes.create_string_buffer(need.value)
            if not self.a.GetTokenInformation(tok, TOKEN_USER, buf, need, ctypes.byref(need)):
                raise OSError(f"GetTokenInformation user {ctypes.get_last_error()}")
            sid_ptr = ctypes.c_void_p.from_buffer_copy(buf.raw[: ctypes.sizeof(ctypes.c_void_p)])
            text = wintypes.LPWSTR()
            if not self.a.ConvertSidToStringSidW(sid_ptr, ctypes.byref(text)):
                raise OSError(f"ConvertSidToStringSid {ctypes.get_last_error()}")
            try:
                return text.value
            finally:
                self.k.LocalFree(text)
        finally:
            self.k.CloseHandle(tok)

    def is_link(self, path: str) -> bool:
        """A reparse point (a junction or a link): asked of the path itself, never of what it leads to."""
        return bool(os.lstat(long_path(path)).st_file_attributes & 0x400)

    def remove_file(self, path: str) -> None:
        """A file that will not go is tried once more with its read-only mark taken off; the error is raised to the caller.
        Every removal goes by the LONG form of the path (names the short form cannot take: a dot at the end, NUL)."""
        lp = long_path(path)
        try:
            os.remove(lp)
        except PermissionError:
            os.chmod(lp, stat.S_IWRITE)
            os.remove(lp)

    def remove_dir(self, path: str) -> None:
        os.rmdir(long_path(path))

    def remove_link(self, path: str) -> None:
        """A link is removed as a link: a directory link by rmdir (its target is not entered), a file link by remove."""
        lp = long_path(path)
        if os.path.isdir(lp) and not os.path.islink(lp):
            os.rmdir(lp)
        else:
            os.remove(lp)

    def assign(self, job: Any, proc: Proc) -> bool:
        return bool(self.k.AssignProcessToJobObject(job, proc.process_handle))

    def in_job(self, job: Any, proc: Proc) -> bool:
        inj = wintypes.BOOL()
        if not self.k.IsProcessInJob(proc.process_handle, job, ctypes.byref(inj)):
            raise OSError(f"IsProcessInJob {ctypes.get_last_error()}")
        return bool(inj.value)

    def resume(self, proc: Proc) -> bool:
        return self.k.ResumeThread(proc.thread_handle) == 1      # the suspend count was 1: it is running now

    def end_process(self, proc: Proc) -> bool:
        self.k.TerminateProcess(proc.process_handle, 1)
        return self.k.WaitForSingleObject(proc.process_handle, 15000) == 0

    def close(self, handle: Any) -> None:
        """Raises when Windows refuses the close; a handle that was never there is nothing to close."""
        if handle and not self.k.CloseHandle(handle):
            raise OSError(f"CloseHandle {ctypes.get_last_error()}")

    def priority_class(self, proc: Proc) -> int:
        return int(self.k.GetPriorityClass(proc.process_handle))


# Moved here from the rows: the rows and the product share one profile and temp folder code.
def make_profile(name: str):
    ub = ctypes.WinDLL("userenv")
    ub.CreateAppContainerProfile.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_void_p,
                                             wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p)]
    ub.CreateAppContainerProfile.restype = ctypes.c_long     # a plain number: ctypes must not raise on it (ALREADY_EXISTS is read below)
    ub.DeleteAppContainerProfile.argtypes = [wintypes.LPCWSTR]
    ub.DeleteAppContainerProfile.restype = ctypes.HRESULT
    sid = ctypes.c_void_p()
    hr = ub.CreateAppContainerProfile(name, PROFILE_TITLE, PROFILE_DESCRIPTION, None, 0, ctypes.byref(sid))
    if hr & 0xFFFFFFFF == 0x800700B7:
        ub.DeriveAppContainerSidFromAppContainerName.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
        ub.DeriveAppContainerSidFromAppContainerName.restype = ctypes.c_long
        hr = ub.DeriveAppContainerSidFromAppContainerName(name, ctypes.byref(sid))
    if hr != 0:
        raise OSError(f"profile HRESULT {hr & 0xFFFFFFFF:#x}")
    adv = ctypes.WinDLL("advapi32")
    adv.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    adv.FreeSid.argtypes = [ctypes.c_void_p]
    text = wintypes.LPWSTR()
    ok = adv.ConvertSidToStringSidW(sid, ctypes.byref(text))
    value = text.value if ok else None
    if ok:
        ctypes.WinDLL("kernel32").LocalFree(text)
    adv.FreeSid(sid)                               # the SID from Create/Derive is freed here (FreeSid), in every case
    if value is None:
        raise OSError("ConvertSidToStringSid")
    return ub, name, value


def known_local_appdata() -> str:
    """The user's real local folder, asked from Windows (SHGetKnownFolderPath, FOLDERID_LocalAppData), never the environment."""
    class _G(ctypes.Structure):
        _fields_ = [("d1", wintypes.DWORD), ("d2", wintypes.WORD), ("d3", wintypes.WORD), ("d4", ctypes.c_ubyte * 8)]
    g = _G(0xF1B32785, 0x6FBA, 0x4FCF, (ctypes.c_ubyte * 8)(0x9D, 0x55, 0x7B, 0x8E, 0x7F, 0x15, 0x70, 0x91))
    shell = ctypes.WinDLL("shell32")
    shell.SHGetKnownFolderPath.argtypes = [ctypes.POINTER(_G), wintypes.DWORD, wintypes.HANDLE, ctypes.POINTER(wintypes.LPWSTR)]
    shell.SHGetKnownFolderPath.restype = ctypes.HRESULT
    p = wintypes.LPWSTR()
    if shell.SHGetKnownFolderPath(ctypes.byref(g), 0, None, ctypes.byref(p)) != 0:
        raise OSError("SHGetKnownFolderPath")
    value = p.value
    ctypes.WinDLL("ole32").CoTaskMemFree(p)
    return value


def container_folder(ub, sid_text) -> str:
    """The container's folder as Windows names it (GetAppContainerFolderPath). Nothing is made here (auditor-3 01:57:25Z, 6:
    the links on the way are looked at before the temp folder is made)."""
    ub.GetAppContainerFolderPath.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.LPWSTR)]
    ub.GetAppContainerFolderPath.restype = ctypes.c_long          # a plain number: the code is read here, not raised by ctypes
    p = wintypes.LPWSTR()
    hr = ub.GetAppContainerFolderPath(sid_text, ctypes.byref(p))
    if hr != 0:
        raise ContainerError(hr & 0xFFFFFFFF)                    # the number of the folder question (auditor-3 04:05:00Z)
    folder = p.value
    ctypes.WinDLL("ole32").CoTaskMemFree(p)
    return folder


def container_temp(ub, sid_text) -> str:
    """The container's temp folder as Windows names it (container_folder + Temp); made if it is not there yet."""
    temp = os.path.join(container_folder(ub, sid_text), "Temp")
    os.makedirs(temp, exist_ok=True)
    return temp


# The product's words for the container profile (the rows pass only their own name).
PROFILE_TITLE = "MeshEmbed serve"
PROFILE_DESCRIPTION = "Runs the local model server for MeshEmbed"
CREATE_NO_WINDOW = 0x08000000
ICACLS_TIMEOUT_S = 30


def windows_folder_from(answer: int, value: str) -> str:
    """The Windows folder from what GetSystemWindowsDirectoryW answered: 0, or an empty folder, is an error (auditor 01:52:47Z)."""
    if not answer or not value:
        raise OSError("GetSystemWindowsDirectoryW gave no folder")
    return value


def windows_dir() -> str:
    """The Windows folder (GetSystemWindowsDirectoryW), checked."""
    buf = ctypes.create_unicode_buffer(260)
    answer = ctypes.WinDLL("kernel32").GetSystemWindowsDirectoryW(buf, 260)
    return windows_folder_from(answer, buf.value)


def run_icacls(args) -> None:
    """Runs one icacls line: no shell, no window, 30 s. The program is always <Windows folder>\\System32\\icacls.exe, built here:
    the first word handed in is dropped, whatever it is, and the rest is the arguments (auditor 01:52:47Z). Any other code than
    0, or the time over, refuses with the word rights_not_set. The output is never kept or logged: it holds the user's name."""
    try:
        program = RIGHTS.icacls_path(windows_dir())
    except OSError as e:
        raise RightsRefused("rights_not_set", f"no Windows folder: {type(e).__name__}")
    cmd = [program] + list(args)[1:]
    kwargs = {"creationflags": CREATE_NO_WINDOW} if sys.platform == "win32" else {}
    try:
        done = subprocess.run(cmd, capture_output=True, timeout=ICACLS_TIMEOUT_S, shell=False, **kwargs)
    except subprocess.TimeoutExpired:
        raise RightsRefused("rights_not_set", "icacls timed out")
    except OSError as e:
        raise RightsRefused("rights_not_set", type(e).__name__)
    if done.returncode != 0:
        raise RightsRefused("rights_not_set", f"icacls code {done.returncode}")


# The clearing's helpers, moved here from the rows (auditor-3 02:06:22Z, 2): the product and the rows share them.
def clear_one_for(api):
    """The clearing of one folder by the real calls: names by the long form, links asked by the long form, removals by it."""
    def clear_one(f, keep=(), until=None, clock=None):
        return RIGHTS.clear_tree(f, listdir=long_listdir, is_link=api.is_link,
                                 is_dir=lambda q: os.path.isdir(RIGHTS.long_path(q)) and not api.is_link(q),
                                 remove_link=api.remove_link, remove_file=api.remove_file, remove_dir=api.remove_dir,
                                 keep=keep, until=until, clock=clock)
    return clear_one


def long_listdir(folder):
    """The names as they are on disk: a listing by the long form keeps a dot at the end (the short form drops it)."""
    return os.listdir(RIGHTS.long_path(folder))


# ---- the process list for the first breath (auditor-3 02:10:08Z, look; auditor MAIN 02:09:16Z: the limited right to look,
# and the terminate right only for what is ours). Module-level, on the WinApi instance's kernel32: the class is not edited here.
TH32CS_SNAPPROCESS = 0x2
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_TERMINATE_SYNC = 0x0001 | 0x00100000          # PROCESS_TERMINATE | SYNCHRONIZE: only for a process of ours
ERROR_NO_MORE_FILES = 18
ERROR_INVALID_PARAMETER = 87                          # OpenProcess on a pid that has ended


class _PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD), ("th32ProcessID", wintypes.DWORD),
                ("th32DefaultHeapID", ctypes.c_size_t), ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", wintypes.LONG), ("dwFlags", wintypes.DWORD),
                ("szExeFile", wintypes.WCHAR * 260)]


def list_processes(api: Any, exe_name: str) -> List[Dict[str, Any]]:
    """One snapshot of the processes called exe_name. Each: pid, path (None when not readable), handle (the limited right, or
    None), status: 'ok' (readable), 'denied' (someone else's, not readable), 'gone' (ended between the list and the opening).
    A snapshot that fails RAISES: the caller answers 'not known', never 'nobody' (auditor-3 02:10:08Z)."""
    k = api.k
    k.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    k.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    snap = k.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snap or int(snap) == ctypes.c_void_p(-1).value:
        raise OSError(f"CreateToolhelp32Snapshot {ctypes.get_last_error()}")
    out: List[Dict[str, Any]] = []
    k.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    k.Process32FirstW.restype = wintypes.BOOL
    k.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    k.Process32NextW.restype = wintypes.BOOL
    try:
        entry = _PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
        ok = k.Process32FirstW(snap, ctypes.byref(entry))
        if not ok and ctypes.get_last_error() != ERROR_NO_MORE_FILES:
            raise OSError(f"Process32FirstW {ctypes.get_last_error()}")
        while ok:
            if entry.szExeFile.casefold() == exe_name.casefold():
                out.append(_process_status(api, int(entry.th32ProcessID)))
            ok = k.Process32NextW(snap, ctypes.byref(entry))
            if not ok and ctypes.get_last_error() != ERROR_NO_MORE_FILES:
                raise OSError(f"Process32NextW {ctypes.get_last_error()}")
    except BaseException:
        for e in out:                                       # a list that raises in the middle closes what it opened (auditor-3 04:03:47Z)
            if e.get("handle") is not None:
                k.CloseHandle(e["handle"])
        raise
    finally:
        k.CloseHandle(snap)
    return out


def _process_status(api: Any, pid: int) -> Dict[str, Any]:
    k = api.k
    k.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k.OpenProcess.restype = wintypes.HANDLE
    h = k.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if not h:
        status = "gone" if ctypes.get_last_error() == ERROR_INVALID_PARAMETER else "denied"
        return {"pid": pid, "status": status, "path": None, "handle": None}
    k.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
    k.QueryFullProcessImageNameW.restype = wintypes.BOOL
    try:
        code = api.exit_code(Proc(h, None, pid))          # before the path: a process ended but still held is gone (auditor-3 04:07:34Z)
    except BaseException:
        k.CloseHandle(h)                                   # the handle is in nobody's list yet: closed before the raise (auditor-3 04:09:23Z)
        raise
    if code is not None:
        k.CloseHandle(h)
        return {"pid": pid, "status": "gone", "path": None, "handle": None}
    buf = ctypes.create_unicode_buffer(32768)
    size = wintypes.DWORD(32768)
    if not k.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
        return {"pid": pid, "status": "denied", "path": None, "handle": h}
    return {"pid": pid, "status": "ok", "path": buf.value, "handle": h}


def open_for_end(api: Any, pid: int) -> Any:
    """A handle with the right to end the process (for ours only). Raises OSError when it cannot (ended in between: gone)."""
    k = api.k
    k.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k.OpenProcess.restype = wintypes.HANDLE
    h = k.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE_SYNC, False, pid)
    if not h:
        err = ctypes.get_last_error()
        failure = OSError(f"OpenProcess for end {err}")
        failure.winerror = err                              # 87 = ended in between; any other error is not 'gone' (auditor MAIN 04:03:07Z, 1)
        raise failure
    return h


def long_form(path: str) -> str:
    """The long form of a path (GetLongPathNameW), so that 'LONGNA~1' and 'Long Name' compare equal. Returns the path itself when
    Windows cannot give the long form (then the comparison is on the text, as before)."""
    k = ctypes.WinDLL("kernel32")
    k.GetLongPathNameW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
    k.GetLongPathNameW.restype = wintypes.DWORD
    buf = ctypes.create_unicode_buffer(32768)
    n = k.GetLongPathNameW(path, buf, 32768)
    return buf.value if 0 < n < 32768 else path


# ---- the clearing's container, derived and never made (auditor-3 04:02:17Z, 5; auditor MAIN 04:02:23Z, 04:02:34Z)
class ContainerError(OSError):
    """DeriveAppContainerSidFromAppContainerName or GetAppContainerFolderPath failed: the HRESULT's number is in .code."""

    def __init__(self, code: int) -> None:
        super().__init__(f"container HRESULT {code:#x}")
        self.code = code


# The numbers Windows gives for 'no profile yet'. Read on the first Windows run (52448752366, d2f8d298): the deriving call answers
# for every name; only the folder question gives 0x80070002 for a name without a profile (auditor MAIN 04:28:44Z).
PROFILE_NOT_THERE_CODES = frozenset({0x80070002})


def derive_container(name: str) -> Tuple[Any, str]:
    """(userenv, the SID as text) for a profile name. Derives only: it never makes a profile. Raises ContainerError(code)."""
    ub = ctypes.WinDLL("userenv")
    ub.DeriveAppContainerSidFromAppContainerName.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
    ub.DeriveAppContainerSidFromAppContainerName.restype = ctypes.c_long
    sid = ctypes.c_void_p()
    hr = ub.DeriveAppContainerSidFromAppContainerName(name, ctypes.byref(sid))
    if hr != 0:
        raise ContainerError(hr & 0xFFFFFFFF)
    adv = ctypes.WinDLL("advapi32")
    adv.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    adv.FreeSid.argtypes = [ctypes.c_void_p]
    text = wintypes.LPWSTR()
    ok = adv.ConvertSidToStringSidW(sid, ctypes.byref(text))
    value = text.value if ok else None
    if ok:
        ctypes.WinDLL("kernel32").LocalFree(text)
    adv.FreeSid(sid)
    if value is None:
        raise OSError("ConvertSidToStringSid")
    return ub, value


def delete_profile(name: str) -> int:
    """DeleteAppContainerProfile for a profile of a TEST name only (the rows remove what they made themselves). Returns the
    HRESULT's number (0 = deleted)."""
    ub = ctypes.WinDLL("userenv")
    ub.DeleteAppContainerProfile.argtypes = [wintypes.LPCWSTR]
    ub.DeleteAppContainerProfile.restype = ctypes.c_long
    return ub.DeleteAppContainerProfile(name) & 0xFFFFFFFF

