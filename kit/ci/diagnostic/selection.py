"""Strict, source-free dispatch selection; never interpret input as shell syntax."""

import json
import os
import re

RUNNERS = {"linux": "ubuntu-24.04", "windows": "windows-2025", "macos": "macos-15"}
TARGET = re.compile(
    r"(root|runtime):([a-z0-9][a-z0-9_-]{0,63})(?: (--lib)| --test ([a-z0-9_]{1,64}))?"
)


def parse(platforms="all", tests=""):
    """Accept comma-separated platforms and at most ten comma-separated cargo targets."""
    if not isinstance(platforms, str) or len(platforms) > 32:
        raise ValueError("diagnostic-platforms")
    chosen = list(RUNNERS) if platforms == "all" else platforms.split(",")
    if (not chosen or len(chosen) != len(set(chosen))
            or any(item not in RUNNERS for item in chosen)):
        raise ValueError("diagnostic-platforms")
    chosen = [item for item in RUNNERS if item in chosen]
    if not isinstance(tests, str) or len(tests) > 2048:
        raise ValueError("diagnostic-targets")
    targets = []
    parts = tests.split(",") if tests else []
    if len(parts) > 10:
        raise ValueError("diagnostic-targets")
    for part in parts:
        match = TARGET.fullmatch(part)
        if match is None:
            raise ValueError("diagnostic-targets")
        workspace, crate, library, test = match.groups()
        args = ["--lib"] if library else ["--test", test] if test else []
        targets.append({"workspace": workspace, "crate": crate, "args": args})
    return {"scope": "diagnostic" if targets or len(chosen) < 3 else "full",
            "platforms": chosen, "targets": targets}


def from_environment(environment):
    selection = parse(environment.get("VALIDATION_PLATFORMS", "all"),
                      environment.get("VALIDATION_TESTS", ""))
    if environment.get("VALIDATION_MODE", "synthetic") != "source":
        if selection != parse():
            raise ValueError("diagnostic-source-only")
    return selection


def matrix(selection):
    return {"runner": [RUNNERS[item] for item in selection["platforms"]]}


def publish(environment):
    """Only validated fixed strings and JSON reach provider output channels."""
    selection = from_environment(environment)
    label = "DIAGNOSTIC core" if selection["scope"] == "diagnostic" else "core"
    with open(environment["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        output.write("matrix=" + json.dumps(matrix(selection), separators=(",", ":")) + "\n")
        output.write("label=" + label + "\n")
        output.write("targeted=" + ("true" if selection["targets"] else "false") + "\n")
    summary(selection, environment)


def summary(selection, environment):
    if selection["scope"] == "diagnostic":
        with open(environment["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as output:
            output.write("## DIAGNOSTIC\n"
                         "Partial feedback only; full admission is still required.\n")


if __name__ == "__main__":
    try:
        publish(os.environ)
    except (ValueError, KeyError):
        raise SystemExit("FAIL diagnostic-selection") from None
