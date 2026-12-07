"""Private canonical planning and the fixed opaque GitHub matrix projection."""

import hashlib
import json
import os
from pathlib import Path

from kit.ci.machines import catalog
from kit.ci.unit_execution import full
from kit.ci.unit_results import manifest, matrix
from .bootstrap import KIT_SHA


def snapshot(control, project, state, inputs):
    mapping = json.loads((state / "source-map.private.json").read_bytes())
    alias = mapping["root"]
    request = dict(sources={alias: dict(Root=str(project), SHA=inputs["source_sha"])},
                   root_alias=alias, source_sha=inputs["source_sha"], base_sha=inputs["base_sha"],
                   tool_directory=str(state / "tooling"),
                   executables=control.call("tools", dict(root=str(project))))
    result = control.call("plan", request)
    classification = control.call("census", request)
    registration = json.loads((project / "ci/registration.json").read_bytes())
    environment = os.environ
    identity = dict(concern=inputs["concern"], source_sha=inputs["source_sha"],
                    base_sha=inputs["base_sha"], control_sha=environment["GITHUB_SHA"],
                    kit_sha=KIT_SHA, composition_sha256=registration["composition_sha256"],
                    selector_sha256=hashlib.sha256(inputs["selector"].encode()).hexdigest(),
                    request_id=inputs["request_id"], ci_repo=environment["GITHUB_REPOSITORY"],
                    workflow_id=environment["REVIEWED_WORKFLOW_ID"],
                    run_id=environment["GITHUB_RUN_ID"],
                    attempt=int(environment["GITHUB_RUN_ATTEMPT"]),
                    url="https://github.com/" + environment["GITHUB_REPOSITORY"] +
                        "/actions/runs/" + environment["GITHUB_RUN_ID"], purpose=inputs["purpose"])
    expected = full.compile(result, identity, classification)
    return request, result, expected


CRITICAL_RUNNERS = ("macos-15-intel", "windows-11-arm", "windows-2025")
WAVE_ONE = 20


def _schedule_execute(rows):
    """Order execute rows to start long critical-path jobs first and space macos-15 requests."""
    critical, macos, normal = [], [], []
    for entry in rows:
        runner = entry["runner"]
        if runner == "macos-15":
            macos.append(entry)
        elif runner in CRITICAL_RUNNERS or entry["work"].get("platform") == "web-linux":
            critical.append(entry)
        else:
            normal.append(entry)
    wave1 = critical + macos[:1]
    fill = max(0, WAVE_ONE - len(wave1))
    wave1.extend(normal[:fill])
    wave2_normal = normal[fill:]
    deferred = macos[1:]
    if len(deferred) >= 2 and wave2_normal:
        return wave1 + deferred[:1] + wave2_normal + deferred[1:]
    return wave1 + wave2_normal + deferred


def routing(expected):
    partitions = {"shared": {"include": []}, "execute": {"include": []}}
    for row in matrix.matrix(expected, full.BATCH_SIZE, max_rows=248)["include"]:
        venue = row["venue"]
        target = "shared" if row["execution"] == "shared" else "execute"
        partitions[target]["include"].append(dict(work=row,
            runner=(catalog.DEFAULTS | catalog.EXTRA)[venue],
            container=catalog.container(venue), timeout=catalog.TIMEOUTS[venue][0]))
    if any(not value["include"] for value in partitions.values()):
        raise ValueError("unit-route-empty")
    partitions["execute"]["include"] = _schedule_execute(partitions["execute"]["include"])
    return partitions


def public_binding(expected):
    identity = expected.data()["identity"]
    return dict({key: identity[key] for key in
                 ("source_sha", "base_sha", "control_sha", "run_id", "attempt")},
                manifest_sha256=expected.sha256)


def publish(values, output):
    if set(values) != {"shared", "execute", "manifest_sha256", "source_sha", "base_sha"}:
        raise ValueError("unit-public-output")
    with Path(output).open("a", encoding="utf8") as target:
        for name, value in values.items():
            text = manifest.canonical(value).decode() if name in ("shared", "execute") else value
            target.write(name + "=" + text + "\n")
