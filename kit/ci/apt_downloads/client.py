"""Capture composition; elevated ownership applies only to public installers."""
from pathlib import Path
import shutil
import sys

ROOT = Path(__file__).resolve().parents[1]


def supervised(capture, command, directory, timeout):
    try:
        return capture.run(command, directory, timeout=timeout)
    except AssertionError:
        record = capture.records[-1]
        if (record.get("exit") == 124 and not record.get("cause")
                and record.get("cleanup_complete") and record.get("readers_joined")):
            record.update(cause="timeout", original_cause="timeout")
        raise


def install(capture, directory, packages, timeout=900):
    command = ["sudo", "-n", "env", "DEBIAN_FRONTEND=noninteractive",
               sys.executable, "-B", str(ROOT / "apt_downloads/install.py"),
               str(timeout), *packages]
    supervised(capture, command, directory, timeout + 15)


def browsers(capture, directory, cli, cache, timeout=1200):
    # Fixed public lock-installed CLI only, before private source is acquired.
    for fallback in (False, True):
        capture.run(["sudo", "-n", sys.executable, "-B", "-c",
                     "import sys;sys.path.insert(0,sys.argv[1]);"
                     "from apt_downloads.policy import configure;"
                     "configure(fallback=sys.argv[2]=='1')", str(ROOT), str(int(fallback))],
                    directory)
        command = ["sudo", "-n", "env", "DEBIAN_FRONTEND=noninteractive",
                   "PLAYWRIGHT_BROWSERS_PATH=" + str(cache),
                   sys.executable, "-B", str(ROOT / "owned_linux/supervisor.py"),
                   str((timeout - 30) / 2), "--", shutil.which("node"), str(cli), "install",
                   "--with-deps", "chromium", "firefox", "webkit"]
        try:
            supervised(capture, command, directory, timeout / 2)
            return
        except AssertionError:
            record = capture.records[-1]
            if (fallback or record.get("exit") not in (1, 124)
                    or not record.get("cleanup_complete")
                    or not record.get("readers_joined")):
                raise
