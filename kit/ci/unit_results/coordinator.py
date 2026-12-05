"""Coordinator-local admission; run from signed control with its registered owner executable."""

import argparse
import dataclasses
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile

from kit.ci.nightly import schedule
from kit.ci.unit_execution import full
from kit.ci.unit_execution.canonical import Control
from kit.ci.unit_route.bootstrap import ROOT, owner
from . import local, provider


def git(root, *arguments):
    result = subprocess.run(["git", "--no-replace-objects", "-c", "core.fsmonitor=false",
        "-c", "core.hooksPath=" + os.devnull, "-C", str(root), *arguments],
        capture_output=True, timeout=30, check=True)
    if len(result.stdout) > 1 << 20:
        raise ValueError("unit-local-git")
    return result.stdout


def checkout(root, sha):
    if (git(root, "rev-parse", "HEAD").strip().decode() != sha
            or git(root, "status", "--porcelain", "--untracked-files=all", "--ignored")):
        raise ValueError("unit-local-checkout")


def rebuild(control, source, identity):
    sources = {identity["concern"]: dict(Root=str(source), SHA=identity["source_sha"])}
    request = dict(sources=sources,
                   root_alias=identity["concern"], source_sha=identity["source_sha"],
                   base_sha=identity["base_sha"], tool_directory="",
                   executables=control.call("tools", dict(root=str(source))))
    return full.compile(control.call("plan", request), identity, control.call("census", request))


def authority(registration, dispatch, run_id):
    inputs, caller = dispatch["inputs"], registration["caller"]
    event = dispatch.get("event", "workflow_dispatch")
    if (event not in ("workflow_dispatch", "schedule")
            or re.fullmatch(r"[1-9][0-9]{0,18}", run_id) is None
            or caller["repository"] != "keeldock-platform/platform-ci"
            or caller["workflow_path"] != ".github/workflows/source-ci.yml"):
        raise ValueError("unit-local-caller")
    route = f'repos/{caller["repository"]}/actions/runs/{run_id}'
    run = local._api(route)
    if event == "schedule":
        expected = schedule.nightly_inputs(run_id, registration["control_sha"],
                                           inputs["source_sha"], inputs["base_sha"])
        if dispatch.get("ref") != "main" or inputs != expected:
            raise ValueError("unit-local-registration")
        title = schedule.nightly_title(run_id, run.get("run_attempt"))
    else:
        title = "/".join(("kd", inputs["concern"], inputs["purpose"],
                          inputs["request_id"], inputs["request_digest"]))
    if (run.get("display_title") != title or run.get("actor", {}).get("login") != caller["actor"]
            or run.get("triggering_actor", {}).get("login") != caller["actor"]
            or registration["concern"] != inputs["concern"] or registration["incident"]
            or not registration["capacity_available"]):
        raise ValueError("unit-local-registration")
    identity = dict(concern=inputs["concern"], source_sha=inputs["source_sha"],
        base_sha=inputs["base_sha"], control_sha=registration["control_sha"],
        kit_sha=registration["kit_sha"], composition_sha256=registration["composition_sha256"],
        selector_sha256=hashlib.sha256(inputs["selector"].encode()).hexdigest(),
        request_id=inputs["request_id"], ci_repo=caller["repository"],
        workflow_id=caller["workflow_id"], run_id=run_id, attempt=run["run_attempt"],
        url=f'https://github.com/{caller["repository"]}/actions/runs/{run_id}',
        purpose=inputs["purpose"])
    current = local.Authority(identity, caller["id"], {}, full.BATCH_SIZE, dispatch["ref"], event)
    local._run(current)
    return current


def admit(arguments):
    source, kit = arguments.source_root.resolve(), arguments.kit_root.resolve()
    dispatch = local._json(arguments.request.read_bytes())
    registered = local._json(git(source, "show", dispatch["inputs"]["base_sha"] +
                                  ":ci/registration.json"))
    checkout(ROOT, registered["control_sha"])
    checkout(kit, registered["kit_sha"])
    checkout(source, dispatch["inputs"]["source_sha"])
    with tempfile.TemporaryDirectory(prefix="unit-admission-") as temporary:
        state = Path(temporary).resolve()
        capture = owner.Capture(state / "capture")
        control = Control(arguments.unit_control.absolute(), capture, source)
        control.call("request", dict(ref=dispatch["ref"], inputs=dispatch["inputs"]))
        control.call("registration", dict(registration=registered,
            control_sha=registered["control_sha"], kit_sha=registered["kit_sha"]))
        current = authority(registered, dispatch, arguments.run_id)
        expected = rebuild(control, source, current.identity)
        current = dataclasses.replace(current, needs=provider.observed_needs(current, expected))
        artifacts = provider.download(current, state)
        local.load(artifacts, current,
                   lambda identity: rebuild(control, source, identity),
                   arguments.age_key.absolute(), arguments.age)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source-root", "kit-root", "unit-control", "request", "age-key"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--age", type=Path, default=Path("age"))
    arguments = parser.parse_args()
    try:
        admit(arguments)
    except Exception:
        print("UNIT_ADMISSION_FAILED")
        return 1
    print("UNIT_ADMISSION_PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
