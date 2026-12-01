"""Diagnostic Mac receipts have a separate identity and can never pass the full decoder."""

import json
import os
from pathlib import Path
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from selection import binding
else:
    from . import binding


def diagnostic(value):
    return (type(value) is dict and value.get("schema_version") == 2
            and type(value.get("selection")) is dict
            and value["selection"].get("scope") == "diagnostic")


def finish(controls, context):
    gates = context["gates"]
    if diagnostic(gates):
        return encode(context)
    record = controls["_build_success_record"](
        context["binding"], context["request"], context["lease_record"], context["diff_sha256"],
        context["versions"], gates)
    controls["_validate_success_record"](
        record, context["binding"], context["request"], context["lease_record"],
        context["diff_sha256"], context["versions"], gates, context["network_captured"],
        context["summary_guard_passed"])
    payload = controls["_canonical_json"](record)
    if len(payload) > controls["MAX_RECEIPT_BYTES"] - len(b"KD-CORE-CONTRACT "):
        raise controls["Refusal"]("capture_invalid", "receipt")
    return payload[:-1]


def encode(context):
    gates = context["gates"]
    expected = binding.record(context["environ"], binding.read(context["environ"], ("macos",)))
    if (any(gates.get(name) != value for name, value in expected.items())
            or not context["network_captured"] or not context["summary_guard_passed"]
            or type(gates.get("outcomes")) is not list or not gates["outcomes"]
            or any(value not in ("passed", "failed") for value in gates["outcomes"])):
        raise ValueError("diagnostic-receipt")
    value = dict(expected, admission="never", selected=len(gates["outcomes"]),
                 passed=gates["outcomes"].count("passed"), failed=gates["outcomes"].count("failed"),
                 token_revocation="confirmed_before_execution", cleanup="complete",
                 summary_guard="passed", network_observation="captured")
    value.update(image_os=context["binding"]["image_os"],
                 image_version=context["binding"]["image_version"],
                 repository_id=context["lease_record"]["repository_id"],
                 reviewed_diff_sha256=context["diff_sha256"],
                 source_signatures="verified", source_tree="uid_read_only")
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def publication(payload, feedback_kind):
    if feedback_kind is not None:
        return "KD-FEEDBACK-PRODUCER ", 0
    value = json.loads(payload) if b'"schema_version":2' in payload else {}
    if diagnostic(value):
        return "KD-CORE-DIAGNOSTIC ", 0 if value["failed"] == 0 else 1
    return "KD-CORE-CONTRACT ", 0


def validate_public(raw, environment):
    prefix = b"KD-CORE-DIAGNOSTIC "
    if (not raw.startswith(prefix) or len(raw) > 4096 or raw.count(b"\n") != 1
            or not raw.endswith(b"\n") or b"\r" in raw):
        raise ValueError("diagnostic-receipt")
    value = json.loads(raw[len(prefix):-1], object_pairs_hook=binding.target_map.unique)
    chosen = binding.read(environment, ("macos",))
    expected = binding.record(environment, chosen)
    fixed = dict(admission="never", token_revocation="confirmed_before_execution",
                 cleanup="complete", summary_guard="passed", network_observation="captured",
                 image_os=environment.get("ImageOS"), image_version=environment.get("ImageVersion"),
                 repository_id=environment.get("SOURCE_REPOSITORY_ID"),
                 reviewed_diff_sha256=environment.get("CORE_CONTRACT_REVIEWED_DIFF_SHA256"),
                 source_signatures="verified", source_tree="uid_read_only")
    if (chosen["scope"] != "diagnostic" or set(value) != set(expected) | set(fixed) | {
            "selected", "passed", "failed"}
            or any(value[name] != field for name, field in (expected | fixed).items())
            or environment.get("GITHUB_WORKFLOW_REF") != "keeldock-platform/platform-ci/"
            ".github/workflows/macos-core-contract.yml@refs/heads/main"
            or environment.get("GITHUB_RUN_ATTEMPT") != "1"
            or any(type(value[name]) is not int or not 0 <= value[name] <= 32
                   for name in ("selected", "passed", "failed"))
            or not value["selected"] or value["selected"] != value["passed"] + value["failed"]
            or (chosen["target_ids"] and value["selected"] != len(chosen["target_ids"]))
            or environment.get("DRIVER_EXIT_STATUS") != ("1" if value["failed"] else "0")
            or json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")
            != raw[len(prefix):-1]):
        raise ValueError("diagnostic-receipt")
    return value


if __name__ == "__main__":
    try:
        validate_public(sys.stdin.buffer.read(4097), os.environ)
    except Exception:
        raise SystemExit("FAIL diagnostic-receipt") from None
