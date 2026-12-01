"""Strict, source-free dispatch selection; never interpret input as shell syntax."""

import json
import os
import re
import sys
from pathlib import Path

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from machines.catalog import (DEFAULTS, EXTRA, FULL, CONTAINERS, has_macos, has_native,
                              is_full, macos_matrix, native_matrix, matrix as machine_matrix)

RUNNERS = DEFAULTS
TARGET_ID = re.compile(r"t[0-9]{2}")


def parse(platforms="all", tests=""):
    """Accept platforms and at most ten distinct anonymous target IDs; never private names."""
    if not isinstance(platforms, str) or len(platforms) > 160:
        raise ValueError("diagnostic-platforms")
    chosen = list(FULL) if platforms == "all" else platforms.split(",")
    if (not chosen or len(chosen) != len(set(chosen))
            or any(item not in (RUNNERS | EXTRA) for item in chosen)):
        raise ValueError("diagnostic-platforms")
    chosen = [item for item in FULL if item in chosen]
    if not isinstance(tests, str) or len(tests) > 39:
        raise ValueError("diagnostic-targets")
    parts = tests.split(",") if tests else []
    if len(parts) > 10 or len(parts) != len(set(parts)):
        raise ValueError("diagnostic-targets")
    if any(TARGET_ID.fullmatch(part) is None for part in parts):
        raise ValueError("diagnostic-targets")
    return {"scope": "full" if is_full(chosen) and not parts else "diagnostic",
            "platforms": chosen, "target_ids": parts, "targets": []}


def dispatch_inputs(environment):
    # Avoid runner env preambles even for invalid dispatch text. The public event
    # itself must contain anonymous IDs only; already-public input cannot be hidden.
    path = environment.get("GITHUB_EVENT_PATH")
    if path and environment.get("GITHUB_EVENT_NAME", "workflow_dispatch") == "workflow_dispatch":
        with open(path, "rb") as source:
            payload = source.read(1024 * 1024 + 1)
        if len(payload) > 1024 * 1024:
            raise ValueError("diagnostic-selection")
        data = json.loads(payload)
        if type(data) is not dict or type(data.get("inputs")) is not dict:
            raise ValueError("diagnostic-selection")
        return data["inputs"].get("platforms", "all"), data["inputs"].get("tests", "")
    return environment.get("VALIDATION_PLATFORMS", "all"), environment.get("VALIDATION_TESTS", "")


def from_environment(environment):
    selection = parse(*dispatch_inputs(environment))
    if environment.get("VALIDATION_MODE", "synthetic") != "source":
        if selection["target_ids"]:
            raise ValueError("diagnostic-source-only")
    return selection


def matrix(selection):
    return machine_matrix(selection["platforms"])


def publish(environment):
    """Only validated fixed strings and JSON reach provider output channels."""
    selection = from_environment(environment)
    label = "DIAGNOSTIC core" if selection["scope"] == "diagnostic" else "core"
    with open(environment["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        output.write("matrix=" + json.dumps(native_matrix(selection["platforms"]), separators=(",", ":")) + "\n")
        macos = json.dumps(macos_matrix(selection["platforms"]), separators=(",", ":"))
        output.write("macos_matrix=" + macos + "\n")
        output.write("label=" + label + "\n")
        output.write("full=" + ("true" if selection["scope"] == "full" else "false") + "\n")
        output.write("targeted=" + ("true" if selection["target_ids"] else "false") + "\n")
        output.write("native=" + ("true" if has_native(selection["platforms"]) else "false") + "\n")
        output.write("macos=" + ("true" if has_macos(selection["platforms"]) else "false") + "\n")
        for machine in CONTAINERS:
            output.write(machine + "=" + ("true" if machine in selection["platforms"] else "false")
                         + "\n")
    summary(selection, environment)


def summary(selection, environment):
    if selection["scope"] == "diagnostic":
        with open(environment["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as output:
            output.write("## DIAGNOSTIC\n"
                         "Partial feedback only; full admission is still required.\n")


if __name__ == "__main__":
    try:
        publish(os.environ)
    except (ValueError, KeyError, OSError):
        raise SystemExit("FAIL diagnostic-selection") from None
