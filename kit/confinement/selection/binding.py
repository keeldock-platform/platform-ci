"""Bind anonymous selections to provider identity without changing default records."""

import hashlib
import json
from pathlib import Path
import sys

CONTROL_CI = Path(__file__).resolve().parents[2] / "ci"
sys.path.insert(0, str(CONTROL_CI))
from diagnostic import selection, target_map


def read(environment, allowed):
    env = dict(environment, VALIDATION_MODE=environment.get("CI_MODE", "source"))
    platforms, tests = selection.dispatch_inputs(env)
    result = selection.parse(platforms, tests)
    if tests and env["VALIDATION_MODE"] != "source":
        raise ValueError("diagnostic-source-only")
    if platforms == "all":
        result["platforms"] = list(allowed)
    elif any(item not in allowed for item in result["platforms"]):
        raise ValueError("diagnostic-machine-unavailable")
    return result


def record(environment, chosen):
    identity = {name: environment.get(name, "") for name in
                ("CI_SHA", "REQUESTED_SOURCE_SHA", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT",
                 "GITHUB_WORKFLOW_REF")}
    if not all(identity.values()):
        raise ValueError("diagnostic-binding")
    public = {name: chosen[name] for name in ("scope", "platforms", "target_ids")}
    binding = dict(schema_version=2, identity=identity, selection=public)
    canonical = json.dumps(binding, sort_keys=True, separators=(",", ":")).encode("ascii")
    return dict(binding, request_sha256=hashlib.sha256(canonical).hexdigest())


def digest(chosen):
    public = {name: chosen[name] for name in ("scope", "platforms", "target_ids")}
    return hashlib.sha256(json.dumps(public, sort_keys=True,
                                     separators=(",", ":")).encode("ascii")).hexdigest()


def validate_map_blob(payload, refusal):
    try:
        return target_map.decode(payload)
    except Exception:
        raise refusal("bootstrap_snapshot_invalid", "bootstrap", core_check="path_mode") from None


def commands(project, chosen, cargo):
    mapping = target_map.read(project)
    result = []
    for index, identifier in enumerate(chosen["target_ids"]):
        if identifier not in mapping:
            raise ValueError("diagnostic-target-unavailable")
        target = mapping[identifier]
        manifest = "Cargo.toml" if target["workspace"] == "root" else "runtime/Cargo.toml"
        argv = (cargo, "test", "--offline", "--locked", "--no-fail-fast", "--manifest-path",
                manifest, "-p", target["crate"], *target["args"])
        result.append(("diagnostic_test_" + str(index + 1), argv))
    return tuple(result)
