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
        if pending[0].is_symlink() or pending[0].is_junction() or not pending[0].is_dir():
            raise OSError("unavailable root")
        while pending:
            if bounded(counts, started):
                break
            directory = pending.pop()
            try:
                with os.scandir(directory) as entries:
                    for entry in entries:
                        if bounded(counts, started):
                            break
                        record(entry, counts, pending)
            except OSError:
                counts["sample_error"] = True
    except OSError:
        counts["sample_error"] = True
    counts["sample_seconds"] = time.monotonic() - started
    return counts


def bounded(counts, started):
    if counts["entries"] >= ENTRY_LIMIT or time.monotonic() - started >= SAMPLE_SECONDS:
        counts["capped"] = True
        return True
    return False


def record(entry, counts, pending):
    counts["entries"] += 1
    if entry.is_symlink() or entry.is_junction():
        counts["links"] += 1
    elif entry.is_dir(follow_symlinks=False):
        counts["directories"] += 1
        pending.append(Path(entry.path))
    elif entry.is_file(follow_symlinks=False):
        counts["files"] += 1
    else:
        counts["other"] += 1
