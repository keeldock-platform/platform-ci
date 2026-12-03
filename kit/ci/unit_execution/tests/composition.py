"""Synthetic composition inputs only; none of these policies authorise source execution."""

import json
from pathlib import Path
import sys

from kit.ci.unit_execution import shared
from kit.ci.unit_execution.policy import Request
from kit.ci.unit_results import manifest
from kit.ci.unit_results.tests import factory


def fixture(families=("portable", "browser", "native", "native", "native")):
    """Build an exhaustive fixture census and reuse the canonical singleton partition."""
    plan = factory.plan(3 + len(families))
    checks, classes, globals, routes = {}, {}, {}, {}
    inputs = frozenset(("sample/input", "unaffected/input"))
    for index, family in enumerate(sorted(shared.ALWAYS)):
        slot = f"s{index:05d}"
        commands = [dict(cwd=".", argv=["node", f"{family}.mjs"])]
        plan["Selected"][index].update(Check="lint", Commands=commands)
        checks[slot] = shared.Check(family, "global", commands)
        classes[slot] = shared.Classification(family, "shared")
        globals[family] = shared.GlobalCheck(commands, inputs)
    native_index = 0
    for index, family in enumerate(families, 3):
        slot = f"s{index:05d}"
        entry = plan["Selected"][index]
        classes[slot] = shared.Classification("source", family)
        routes[slot] = family
        if family == "native":
            entry["Platform"] = ("linux-debian", "windows-x64", "macos-arm64")[native_index]
            native_index += 1
        elif family == "portable":
            entry["Commands"] = [dict(cwd="sample", argv=[
                "npm", "run", "test:unit", "--", "--retry=0"])]
        elif family == "browser":
            entry.update(Platform="web-linux", Variant="firefox", Check="e2e")
            entry["Commands"] = [dict(cwd="sample", argv=[
                "npm", "run", "test:browser", "--", "--project=firefox",
                "--reporter=json", "--retries=0"])]
    expected = manifest.build(plan, factory.identity(), factory.classification())
    policy = shared.Policy(checks, classes, inputs, globals)
    request = Request(expected, factory.identity(), expected.sha256, "shared",
                      "linux-debian", policy.row(expected))
    return request, policy, shared.partition(request, policy, routes)


def outputs():
    """Emit opaque synthetic fixture rows only, never a manifest or source policy."""
    _, _, partitions = fixture()
    return {key: value for kind, rows in partitions.items() for key, value in (
        (f"has_{kind}", str(bool(rows["include"])).lower()),
        (f"{kind}_matrix", json.dumps(rows, separators=(",", ":"))))}


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("fixture-output-path")
    with Path(sys.argv[1]).open("a") as output:
        for key, value in outputs().items():
            output.write(f"{key}={value}\n")
