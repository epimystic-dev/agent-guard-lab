"""Windows job objects for the SafeRunner.

A job object is a kernel object that groups processes: everything that
a process in the job starts is in the job too, and the whole group can
be terminated at once. The subprocess is started suspended, put into
the job and only then resumed, so it cannot start anything outside.
"""

from __future__ import annotations

import ctypes
import subprocess
import threading
import time
from ctypes import wintypes
from typing import Any


_CREATE_SUSPENDED = 0x4
_BASIC_ACCOUNTING_INFORMATION = 1
_EXTENDED_LIMIT_INFORMATION = 9
_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
_TH32CS_SNAPTHREAD = 0x4
_THREAD_SUSPEND_RESUME = 0x2
_INVALID_HANDLE = ctypes.c_void_p(-1).value


class _BasicAccounting(ctypes.Structure):
    _fields_ = [
        ("TotalUserTime", ctypes.c_int64),
        ("TotalKernelTime", ctypes.c_int64),
        ("ThisPeriodTotalUserTime", ctypes.c_int64),
        ("ThisPeriodTotalKernelTime", ctypes.c_int64),
        ("TotalPageFaultCount", wintypes.DWORD),
        ("TotalProcesses", wintypes.DWORD),
        ("ActiveProcesses", wintypes.DWORD),
        ("TotalTerminatedProcesses", wintypes.DWORD),
    ]


class _BasicLimits(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class _ExtendedLimits(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _BasicLimits),
        ("IoInfo", ctypes.c_uint64 * 6),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class _ThreadEntry(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ThreadID", wintypes.DWORD),
        ("th32OwnerProcessID", wintypes.DWORD),
        ("tpBasePri", wintypes.LONG),
        ("tpDeltaPri", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
    ]


def _declare(lib: Any, name: str, restype: Any, *argtypes: Any) -> Any:
    f = getattr(lib, name)
    f.restype = restype
    f.argtypes = argtypes
    return f


_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
_CreateJobObject = _declare(
    _k32, "CreateJobObjectW", wintypes.HANDLE,
    ctypes.c_void_p, wintypes.LPCWSTR)
_SetInformationJobObject = _declare(
    _k32, "SetInformationJobObject", wintypes.BOOL,
    wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD)
_QueryInformationJobObject = _declare(
    _k32, "QueryInformationJobObject", wintypes.BOOL,
    wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
    ctypes.c_void_p)
_AssignProcessToJobObject = _declare(
    _k32, "AssignProcessToJobObject", wintypes.BOOL,
    wintypes.HANDLE, wintypes.HANDLE)
_TerminateJobObject = _declare(
    _k32, "TerminateJobObject", wintypes.BOOL,
    wintypes.HANDLE, wintypes.UINT)
_CloseHandle = _declare(_k32, "CloseHandle", wintypes.BOOL, wintypes.HANDLE)
_CreateToolhelp32Snapshot = _declare(
    _k32, "CreateToolhelp32Snapshot", wintypes.HANDLE,
    wintypes.DWORD, wintypes.DWORD)
_Thread32First = _declare(
    _k32, "Thread32First", wintypes.BOOL, wintypes.HANDLE, ctypes.c_void_p)
_Thread32Next = _declare(
    _k32, "Thread32Next", wintypes.BOOL, wintypes.HANDLE, ctypes.c_void_p)
_OpenThread = _declare(
    _k32, "OpenThread", wintypes.HANDLE,
    wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
_ResumeThread = _declare(
    _k32, "ResumeThread", wintypes.DWORD, wintypes.HANDLE)

try:
    _NtResumeProcess = _declare(
        ctypes.WinDLL("ntdll"), "NtResumeProcess", wintypes.LONG,
        wintypes.HANDLE)
except (OSError, AttributeError):  # not a documented function
    _NtResumeProcess = None


def _resume_threads(pid: int) -> bool:
    """Resume the threads of a process one by one. Slow: the snapshot
    holds every thread of the system."""
    snapshot = _CreateToolhelp32Snapshot(_TH32CS_SNAPTHREAD, 0)
    if snapshot in (None, _INVALID_HANDLE):
        return False
    resumed = False
    try:
        entry = _ThreadEntry()
        entry.dwSize = ctypes.sizeof(entry)
        more = _Thread32First(snapshot, ctypes.byref(entry))
        while more:
            if entry.th32OwnerProcessID == pid:
                thread = _OpenThread(
                    _THREAD_SUSPEND_RESUME, False, entry.th32ThreadID)
                if thread:
                    if _ResumeThread(thread) != 0xFFFFFFFF:
                        resumed = True
                    _CloseHandle(thread)
            more = _Thread32Next(snapshot, ctypes.byref(entry))
    finally:
        _CloseHandle(snapshot)
    return resumed


def _resume(proc: Any) -> bool:
    if _NtResumeProcess is not None and _NtResumeProcess(
            int(proc._handle)) == 0:
        return True
    return _resume_threads(proc.pid)


class Job:
    """One job object for one subprocess. Closing it kills whatever is
    still in it. Raises OSError if it cannot be created."""

    def __init__(self) -> None:
        self.assigned = False
        self._lock = threading.Lock()
        self._handle = _CreateJobObject(None, None)
        if not self._handle:
            raise ctypes.WinError(ctypes.get_last_error())
        limits = _ExtendedLimits()
        limits.BasicLimitInformation.LimitFlags = _LIMIT_KILL_ON_JOB_CLOSE
        if not _SetInformationJobObject(
            self._handle, _EXTENDED_LIMIT_INFORMATION,
            ctypes.byref(limits), ctypes.sizeof(limits),
        ):
            error = ctypes.WinError(ctypes.get_last_error())
            self.close()
            raise error

    def start(self, args: Any, **popen_kwargs: Any) -> Any:
        """Start a subprocess in the job. ``assigned`` is False
        afterwards if it runs outside the job."""
        proc = subprocess.Popen(  # noqa: S603 (allowlist enforced)
            args, creationflags=_CREATE_SUSPENDED, **popen_kwargs)
        resumed = False
        try:
            self.assigned = bool(_AssignProcessToJobObject(
                self._handle, int(proc._handle)))
            resumed = _resume(proc)
        finally:
            if not resumed:
                proc.kill()
                proc.wait()
                proc.stdout.close()
                proc.stderr.close()
        if not resumed:
            raise OSError("the suspended process could not be resumed")
        return proc

    def terminate(self) -> bool:
        """Terminate every process in the job; return True once none is
        left. Termination is not immediate, so wait up to 1 s."""
        with self._lock:
            if not self._handle or not _TerminateJobObject(self._handle, 1):
                return False
            info = _BasicAccounting()
            deadline = time.monotonic() + 1.0
            while _QueryInformationJobObject(
                self._handle, _BASIC_ACCOUNTING_INFORMATION,
                ctypes.byref(info), ctypes.sizeof(info), None,
            ):
                if info.ActiveProcesses == 0:
                    return True
                if time.monotonic() >= deadline:
                    break
                time.sleep(0.005)
            return False

    def close(self) -> None:
        with self._lock:
            if self._handle:
                _CloseHandle(self._handle)
                self._handle = None
