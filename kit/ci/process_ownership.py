"""Bounded process ownership; Windows mirrors the maintained kit's suspended-job pattern."""
import ctypes as C
import os
import signal
import subprocess
import time


class OwnershipError(Exception):
    pass


def wait_empty(owner, seconds=5):
    deadline = time.monotonic() + seconds
    while True:
        owner.reap()
        if owner.empty():
            return
        if time.monotonic() >= deadline:
            raise OwnershipError("ownership-not-empty")
        time.sleep(0.02)


class PosixGroup:
    def __init__(self, argv, **kwargs):
        self.process = subprocess.Popen(argv, start_new_session=True, **kwargs)
        self.pgid = self.process.pid

    def reap(self):
        self.process.poll()

    def empty(self):
        try:
            os.killpg(self.pgid, 0)
            return False
        except ProcessLookupError:
            return True
        except PermissionError:
            # Darwin can report EPERM for an unreaped, exited group. This is
            # not absence: only a later ESRCH/ProcessLookupError admits cleanup.
            return False

    def terminate(self):
        try:
            os.killpg(self.pgid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            pass
        grace = time.monotonic() + 0.2
        while not self.empty() and time.monotonic() < grace:
            self.reap()
            time.sleep(0.02)
        # A reaped direct child is not evidence that its group has stopped.
        try:
            os.killpg(self.pgid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        wait_empty(self)

    def close(self):
        pass


# Fixed-width Win32 declarations also permit ABI layout tests on POSIX hosts.
DWORD, LONG, HANDLE, SIZE = C.c_uint32, C.c_int32, C.c_void_p, C.c_size_t


class BasicLimits(C.Structure):
    _fields_ = [("process_time", C.c_int64), ("job_time", C.c_int64), ("flags", DWORD),
                ("min_working_set", SIZE), ("max_working_set", SIZE), ("active_limit", DWORD),
                ("affinity", SIZE), ("priority", DWORD), ("scheduling", DWORD)]


class ExtendedLimits(C.Structure):
    _fields_ = [("basic", BasicLimits), ("io", C.c_uint64 * 6), ("process_memory", SIZE),
                ("job_memory", SIZE), ("peak_process_memory", SIZE), ("peak_job_memory", SIZE)]


class Accounting(C.Structure):
    _fields_ = [("times", C.c_int64 * 4), ("faults", DWORD), ("total", DWORD),
                ("active", DWORD), ("terminated", DWORD)]


class ThreadEntry(C.Structure):
    _fields_ = [("size", DWORD), ("usage", DWORD), ("tid", DWORD), ("pid", DWORD),
                ("base_priority", LONG), ("delta_priority", LONG), ("flags", DWORD)]


def windows_api():
    kernel = C.WinDLL("kernel32", use_last_error=True)
    signatures = {
        "CreateJobObjectW": ([C.c_void_p, C.c_wchar_p], HANDLE),
        "SetInformationJobObject": ([HANDLE, C.c_int, C.c_void_p, DWORD], LONG),
        "AssignProcessToJobObject": ([HANDLE, HANDLE], LONG),
        "TerminateJobObject": ([HANDLE, C.c_uint], LONG),
        "QueryInformationJobObject": ([HANDLE, C.c_int, C.c_void_p, DWORD, C.c_void_p], LONG),
        "CloseHandle": ([HANDLE], LONG),
        "CreateToolhelp32Snapshot": ([DWORD, DWORD], HANDLE),
        "Thread32First": ([HANDLE, C.POINTER(ThreadEntry)], LONG),
        "Thread32Next": ([HANDLE, C.POINTER(ThreadEntry)], LONG),
        "OpenThread": ([DWORD, LONG, DWORD], HANDLE),
        "ResumeThread": ([HANDLE], DWORD),
    }
    for name, (arguments, result) in signatures.items():
        function = getattr(kernel, name)
        function.argtypes, function.restype = arguments, result
    return kernel


class WindowsJob:
    def __init__(self, argv, **kwargs):
        self.api = windows_api()
        self.job = self.api.CreateJobObjectW(None, None)
        self.process = None
        self.process_handle_closed = False
        if not self.job:
            raise OwnershipError("job-create")
        try:
            limits = ExtendedLimits()
            limits.basic.flags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            if not self.api.SetInformationJobObject(self.job, 9, C.byref(limits), C.sizeof(limits)):
                raise OwnershipError("job-limits")
            # No candidate code or descendant may run before job assignment.
            self.process = subprocess.Popen(argv, creationflags=0x4, **kwargs)  # CREATE_SUSPENDED
            if not self.api.AssignProcessToJobObject(self.job, int(self.process._handle)):
                raise OwnershipError("job-assign")
            self.resume_primary()
        except BaseException:
            try:
                if self.process is not None:
                    terminated = self.api.TerminateJobObject(self.job, 1)
                    if self.process.poll() is None:
                        self.process.kill()  # also covers failed job assignment
                    self.process.wait(timeout=5)
                    if not terminated:
                        raise OwnershipError("job-abort")
                    wait_empty(self)
                    for pipe in (self.process.stdout, self.process.stderr):
                        if pipe is not None:
                            pipe.close()
            finally:
                self.close()
            raise

    def resume_primary(self):
        snapshot = self.api.CreateToolhelp32Snapshot(0x4, 0)  # TH32CS_SNAPTHREAD
        if snapshot in (None, HANDLE(-1).value):
            raise OwnershipError("thread-snapshot")
        try:
            entry = ThreadEntry()
            entry.size = C.sizeof(entry)
            found = self.api.Thread32First(snapshot, C.byref(entry))
            while found:
                if entry.pid == self.process.pid:
                    thread = self.api.OpenThread(0x2, False, entry.tid)  # THREAD_SUSPEND_RESUME
                    if not thread:
                        raise OwnershipError("thread-open")
                    try:
                        if self.api.ResumeThread(thread) != 1:
                            raise OwnershipError("thread-resume")
                        return
                    finally:
                        self.close_handle(thread)
                entry.size = C.sizeof(entry)
                found = self.api.Thread32Next(snapshot, C.byref(entry))
            raise OwnershipError("thread-missing")
        finally:
            self.close_handle(snapshot)

    def close_handle(self, handle):
        if not self.api.CloseHandle(handle):
            raise OwnershipError("handle-close")

    def reap(self):
        if self.process.poll() is not None and not self.process_handle_closed:
            self.process._handle.Close()
            self.process_handle_closed = True

    def empty(self):
        info = Accounting()
        if not self.api.QueryInformationJobObject(self.job, 1, C.byref(info), C.sizeof(info), None):
            raise OwnershipError("job-query")
        return info.active == 0

    def terminate(self):
        if not self.api.TerminateJobObject(self.job, 1):
            raise OwnershipError("job-terminate")
        wait_empty(self)

    def close(self):
        if self.job:
            job, self.job = self.job, None
            self.close_handle(job)


def start(argv, **kwargs):
    return (WindowsJob if os.name == "nt" else PosixGroup)(argv, **kwargs)
