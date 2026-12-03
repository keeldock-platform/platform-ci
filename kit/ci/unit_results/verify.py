"""Reconcile canonical result-v1 envelopes against exact private expected work.

This is a deliberately narrower admission predicate, not a replacement result schema.
The canonical schema and semantic validator remain in ci-kit internal/protocol.
"""

from datetime import datetime
import re

from .manifest import canonical, result_identities, validate

RESULT_KEYS = frozenset(("schema_version", "cli_version", "command", "scope", "state", "ok",
                         "exit_code", "admission_eligible", "identity", "coverage", "stages",
                         "error", "operation", "local"))
STAGE_KEYS = frozenset(("slot", "platform", "state", "failure_class", "started_at", "completed_at"))
STAGES = frozenset(("preflight", "acquire", "plan", "setup", "checks", "cleanup", "finalizer"))


def _stage_time(value):
    if value is None:
        return None
    pattern = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    pattern += r"(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})"
    if type(value) is not str or len(value) > 40 or re.fullmatch(pattern, value) is None:
        raise ValueError("unit-result-stage")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError("unit-result-stage") from None
    if parsed.utcoffset() is None:
        raise ValueError("unit-result-stage")
    return parsed


def _stages(stages, platform):
    if type(stages) is not list or not 3 <= len(stages) <= len(STAGES):
        raise ValueError("unit-result-stage")
    seen = set()
    for stage in stages:
        if type(stage) is not dict or set(stage) != STAGE_KEYS:
            raise ValueError("unit-result-stage")
        slot = stage["slot"]
        if (type(slot) is not str or slot not in STAGES or slot in seen
                or stage["platform"] not in (None, platform) or stage["state"] != "passed"
                or stage["failure_class"] is not None):
            raise ValueError("unit-result-stage")
        started, completed = _stage_time(stage["started_at"]), _stage_time(stage["completed_at"])
        if (started is None) != (completed is None):
            raise ValueError("unit-result-stage")
        if started is not None and completed < started:
            raise ValueError("unit-result-stage")
        seen.add(slot)
    if not {"checks", "cleanup", "finalizer"} <= seen:
        raise ValueError("unit-result-stage")


def _passed(result, platform):
    if type(result) is not dict or set(result) != RESULT_KEYS:
        raise ValueError("unit-result")
    if (type(result["schema_version"]) is not int or result["schema_version"] != 1
            or type(result["exit_code"]) is not int or result["exit_code"] != 0
            or result["ok"] is not True or result["admission_eligible"] is not True
            or result["scope"] != "hosted" or result["state"] != "passed"):
        raise ValueError("unit-result-outcome")
    if (result["command"] not in ("run", "status", "wait")
            or type(result["cli_version"]) is not str or not result["cli_version"]
            or len(result["cli_version"]) > 128 or result["error"] is not None
            or result["local"] is not None or result["operation"] is not None):
        raise ValueError("unit-result")
    expected = {"expected_platforms": [platform], "completed_platforms": [platform]}
    if result["coverage"] != expected:
        raise ValueError("unit-result-coverage")
    _stages(result["stages"], platform)


def verify(manifest, results, identity, expected_sha256):
    """Reject missing/extra/duplicate/stale or incomplete unit × variant × shard evidence.

    No result wrapper is introduced: each envelope identifies its work through the canonical
    selector_sha256, derived by result_identity after independently resolving its matrix slot.
    The current identity comes from trusted control/caller context, never from result contents.
    """
    if type(expected_sha256) is not str:
        raise ValueError("unit-manifest-binding")
    data = validate(manifest, identity, expected_sha256)
    entries = data["plan"]["Selected"]
    if type(results) is not list or len(results) != len(entries):
        raise ValueError("unit-result-completeness")
    canonical(results)
    expected = {}
    for entry, bound in zip(entries, result_identities(manifest)):
        expected[bound["selector_sha256"]] = (bound, entry["Platform"])
    seen = set()
    for result in results:
        if type(result) is not dict or type(result.get("identity")) is not dict:
            raise ValueError("unit-result")
        bound = result["identity"]
        selector = bound.get("selector_sha256")
        if type(selector) is not str or selector not in expected or selector in seen:
            raise ValueError("unit-result-binding")
        current, platform = expected[selector]
        if bound != current or type(bound.get("attempt")) is not int:
            raise ValueError("unit-result-binding")
        _passed(result, platform)
        seen.add(selector)
