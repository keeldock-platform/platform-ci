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
        "OpenProcess": ([DWORD, LONG, DWORD], HANDLE),
        "WaitForSingleObject": ([HANDLE, DWORD], DWORD),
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
        self.process_handles = {}
        self.unopened = set()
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
            self.observe_members()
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
                    self.confirm_exit(time.monotonic() + 5)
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
        # ActiveProcesses/PID-list removal can precede a process object's signal.
        # Retain SYNCHRONIZE handles before requesting asynchronous termination.
        deadline = time.monotonic() + 5
        try:
            self.observe_members(deadline)
        finally:
            if not self.api.TerminateJobObject(self.job, 1):
                raise OwnershipError("job-terminate")
        self.confirm_exit(deadline)

    def member_ids(self):
        capacity = 64
        while capacity <= 4096:
            buffer = C.create_string_buffer(8 + capacity * C.sizeof(SIZE))
            counts = (DWORD * 2).from_buffer(buffer)
            success = self.api.QueryInformationJobObject(self.job, 3, C.byref(buffer), C.sizeof(buffer), None)
            if not success and C.get_last_error() != 234:  # ERROR_MORE_DATA
                raise OwnershipError("job-process-list")
            if success and counts[0] == counts[1] and counts[1] <= capacity:
                return set((SIZE * counts[1]).from_buffer(buffer, 8))
            capacity = max(capacity * 2, counts[0])
        raise OwnershipError("job-process-limit")

    def observe_members(self, deadline=None):
        for pid in (self.member_ids() | self.unopened) - self.process_handles.keys():
            if deadline is not None and time.monotonic() >= deadline:
                raise OwnershipError("job-process-exit")
            if not pid:
                raise OwnershipError("job-process-id")
            handle = self.api.OpenProcess(0x100000, False, pid)  # SYNCHRONIZE
            if handle:
                self.process_handles[pid] = handle
                self.unopened.discard(pid)
            elif C.get_last_error() == 87:  # ERROR_INVALID_PARAMETER: PID is already gone
                self.unopened.discard(pid)
            else:
                self.unopened.add(pid)  # do not mistake access denial for exit

    def confirm_exit(self, deadline):
        while True:
            self.observe_members(deadline)
            if self.empty() and not self.unopened:
                checked = set(self.process_handles)
                for handle in self.process_handles.values():
                    remaining = int((deadline - time.monotonic()) * 1000)
                    if remaining <= 0 or self.api.WaitForSingleObject(handle, remaining) != 0:
                        raise OwnershipError("job-process-exit")
                self.observe_members(deadline)
                if self.empty() and not self.unopened and checked == set(self.process_handles):
                    # Explicitly wait the Popen too; a zero job count alone did
                    # not reap it and could leave its ResourceWarning armed.
                    self.process.wait(timeout=max(0.001, deadline - time.monotonic()))
                    self.reap()
                    return
            if time.monotonic() >= deadline:
                raise OwnershipError("job-process-exit")
            time.sleep(0.02)

    def close(self):
        failed = False
        if self.job:
            job, self.job = self.job, None
            try:
                self.close_handle(job)
            except OwnershipError:
                failed = True
        for handle in self.process_handles.values():
            try:
                self.close_handle(handle)
            except OwnershipError:
                failed = True
        self.process_handles.clear()
        if failed:
            raise OwnershipError("handle-close")


def start(argv, **kwargs):
    descriptors = getattr(kwargs.get("cwd"), "pass_fds", ())
    if os.name != "nt" and descriptors:
        argv = kwargs["cwd"].launch(argv)
        kwargs["cwd"] = None
        kwargs["pass_fds"] = descriptors
    return (WindowsJob if os.name == "nt" else PosixGroup)(argv, **kwargs)
