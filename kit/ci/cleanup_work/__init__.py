"""Bounded metadata sample for sealed cleanup evidence; never performs deletion."""
import os
from pathlib import Path
import time

ENTRY_LIMIT = 16384
SAMPLE_SECONDS = 1


def sample(root):
    started = time.monotonic()
    counts = dict(entries=0, files=0, directories=0, links=0, other=0,
                  capped=False, sample_error=False)
    pending = [Path(root)]
    try:
        if is_link(pending[0]) or not pending[0].is_dir():
            raise OSError("unavailable root")
        while pending and not bounded(counts, started):
            scan_directory(pending.pop(), counts, pending, started)
    except OSError:
        counts["sample_error"] = True
    counts["sample_seconds"] = time.monotonic() - started
    return counts


def scan_directory(directory, counts, pending, started):
    try:
        with os.scandir(directory) as entries:
            scan_entries(entries, counts, pending, started)
    except OSError:
        counts["sample_error"] = True


def scan_entries(entries, counts, pending, started):
    while not bounded(counts, started):
        try:
            entry = next(entries)
        except StopIteration:
            return
        record(entry, counts, pending)


def is_link(path):
    if path.is_symlink():
        return True
    if os.name != "nt":
        return False
    junction = getattr(path, "is_junction", None)
    if junction is None:
        raise OSError("unavailable metadata")
    return junction()


def bounded(counts, started):
    if counts["entries"] >= ENTRY_LIMIT or time.monotonic() - started >= SAMPLE_SECONDS:
        counts["capped"] = True
        return True
    return False


def record(entry, counts, pending):
    counts["entries"] += 1
    if is_link(entry):
        counts["links"] += 1
    elif entry.is_dir(follow_symlinks=False):
        counts["directories"] += 1
        pending.append(Path(entry.path))
    elif entry.is_file(follow_symlinks=False):
        counts["files"] += 1
    else:
        counts["other"] += 1
