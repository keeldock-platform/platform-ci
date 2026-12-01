"""Bounded public apt attempts, supervised as root; official fallback only."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apt_downloads.policy import configure
from owned_linux.supervisor import run


def install(packages, budget):
    # Each attempt gets an independent bound, with reserve for update and cleanup.
    update = min(120, (budget - 30) / 6)
    transfer = (budget - 30) / 2 - update
    for fallback in (False, True):
        configure(fallback=fallback)
        code = run(["apt-get", "update"], update)
        if not code:
            code = run(["apt-get", "install", "-y", "--no-install-recommends",
                        *packages], transfer)
        print("PUBLIC apt-attempt", int(fallback) + 1, "exit", code, flush=True)
        if not code:
            return 0
    return code


if __name__ == "__main__":
    assert len(sys.argv) > 2
    sys.exit(install(sys.argv[2:], float(sys.argv[1])))
