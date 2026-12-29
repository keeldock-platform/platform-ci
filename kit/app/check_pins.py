#!/usr/bin/env python3
"""Local Git-only pin preflight; no compiler, network or source credential."""
import argparse
from pathlib import Path
import subprocess
import tempfile

import capture
import fetch
import madeup

SCENARIOS = ((), ("compile", "failing-test", "crash", "endless-test", "missing-package"),
             ("disk-full",), ("refused-policy",), ("case-clean",), ("case-missing",),
             ("case-listed-failure",), ("case-unlisted-failure",))


def verify(roots, sources, shas, state):
    """Call on clean closed checkouts; verify registered cross-pins in both directions.

    A loose local object alone is insufficient: it must be reachable from the
    handed-off source tip, because the prerequisite-free bundle contains its history.
    This checks local object closure, not publication or remote access grants.
    """
    env = capture.environment(state)
    def git(alias, *args):
        return subprocess.run(["git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=" + str(Path(state) / "empty"), *args],
                              cwd=roots[alias], env=env, capture_output=True, check=True).stdout.decode().strip()
    for alias in roots:
        if not fetch.SHA.fullmatch(shas[alias]) or git(alias, "rev-parse", "HEAD") != shas[alias] or git(alias, "status", "--porcelain"):
            raise ValueError("pin preflight requires clean pinned checkouts")
    count = 0
    for alias, revisions in fetch.pinned(roots.values(), sources).items():
        for revision in revisions:
            git(alias, "cat-file", "-e", revision + "^{commit}")
            git(alias, "merge-base", "--is-ancestor", revision, shas[alias])
            count += 1
    return count


def fixtures():
    for faults in SCENARIOS:
        with tempfile.TemporaryDirectory(prefix="app-pin-check-") as temp:
            state = Path(temp)
            sources, shas = madeup.build(state, capture.Capture(state / "capture"), list(faults))
            roots = {alias: state / "made-up" / alias for alias in sources}
            if verify(roots, sources, shas, state) < 1:
                raise ValueError("fixture lost its cross-source pin")
    return len(SCENARIOS)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--made-up", action="store_true", required=True)
    parser.parse_args()
    print("Pin preflight passed: %d made-up input sets" % fixtures())
