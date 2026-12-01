"""One-use encrypted Mac diagnostics bind the same shared selection as the worker."""

import json
import os

from . import binding


def validate(request, environment):
    chosen = binding.read(environment, ("macos",))
    digest = binding.digest(chosen) if chosen["scope"] == "diagnostic" else None
    if (request.get("selection_sha256") != digest
            or digest is not None and request["kind"] != "build_diagnostics"):
        raise ValueError("diagnostic-request-binding")
    return chosen


def payload(outcome):
    expected = binding.record(os.environ, binding.read(os.environ, ("macos",)))
    if (any(outcome.get(name) != value for name, value in expected.items())
            or type(outcome.get("outcomes")) is not list or not outcome["outcomes"]
            or any(value not in ("passed", "failed") for value in outcome["outcomes"])):
        raise ValueError("diagnostic-worker-binding")
    return json.dumps(dict(outcome, admission="never"),
                      sort_keys=True, separators=(",", ":")).encode("ascii")


def full_payload(original):
    chosen = binding.read(os.environ, ("macos",))
    if chosen["scope"] == "full" or chosen["target_ids"]:
        return original
    record = dict(binding.record(os.environ, chosen), admission="never")
    return (b"DIAGNOSTIC " + json.dumps(record, sort_keys=True,
            separators=(",", ":")).encode("ascii") + b"\n" + original)
