"""Root subreaper: own public provisioning descendants across sudo/session changes."""
import ctypes
import os
from pathlib import Path
import signal
import subprocess
import sys
import time


def children():
    result = set()
    for task in Path("/proc/self/task").iterdir():
        result.update(map(int, (task / "children").read_text().split()))
    return result


def reap(statuses):
    while True:
        try:
            pid, status = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return True
        if not pid:
            return False
        statuses[pid] = os.waitstatus_to_exitcode(status)


def cleanup(statuses):
    # Killed parents reparent even setsid/double-fork children to this subreaper.
    deadline = time.monotonic() + 5
    while not reap(statuses):
        for pid in children():
            try:
                fd = os.pidfd_open(pid)
            except ProcessLookupError:
                continue
            try:
                signal.pidfd_send_signal(fd, signal.SIGKILL)
            except ProcessLookupError:
                pass  # exited after pidfd_open; the next reap still must confirm it
            finally:
                os.close(fd)
        if time.monotonic() >= deadline:
            raise RuntimeError("public-provision-cleanup")
        time.sleep(0.01)


def run(argv, timeout):
    assert sys.platform == "linux" and os.geteuid() == 0
    libc = ctypes.CDLL(None, use_errno=True)
    assert libc.prctl(36, 1, 0, 0, 0) == 0  # PR_SET_CHILD_SUBREAPER
    interrupted = []
    previous = {sig: signal.signal(sig, lambda *_: interrupted.append(True))
                for sig in (signal.SIGTERM, signal.SIGINT)}
    statuses = {}
    process = subprocess.Popen(argv, start_new_session=True)
    deadline = time.monotonic() + timeout
    timed_out = False
    try:
        while process.pid not in statuses:
            reap(statuses)
            if interrupted or time.monotonic() >= deadline:
                timed_out = True
                break
            time.sleep(0.02)
    finally:
        cleanup(statuses)
        process.returncode = statuses[process.pid]
        for sig, handler in previous.items():
            signal.signal(sig, handler)
    return 124 if timed_out else process.returncode


if __name__ == "__main__":
    try:
        assert len(sys.argv) > 3 and 0 < float(sys.argv[1]) <= 1500
        assert sys.argv[2] == "--"
        code = run(sys.argv[3:], float(sys.argv[1]))
    except Exception:
        print("PUBLIC supervisor-refused", file=sys.stderr, flush=True)
        code = 125  # ownership failure is never eligible for a download retry
    sys.exit(code)
