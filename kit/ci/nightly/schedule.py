"""Deterministic scheduled nightly dispatch synthesis and fail-closed release freeze."""

import hashlib
import json
import re

from kit.ci.unit_results.manifest import canonical

SHA_RE = re.compile(r"[a-f0-9]{40}")
RUN_ID_RE = re.compile(r"[1-9][0-9]{0,18}")
CRON = "17 2 * * *"


def _require_sha(value):
    if type(value) is not str or SHA_RE.fullmatch(value) is None:
        raise ValueError("nightly-sha")


def _require_run_id(value):
    if type(value) is not str or RUN_ID_RE.fullmatch(value) is None:
        raise ValueError("nightly-run-id")


def nightly_request_id(run_id, control_sha, source_sha, base_sha):
    """Derive a deterministic RFC 4122 UUIDv4 shared across all jobs of one scheduled run."""
    _require_run_id(run_id)
    for sha in (control_sha, source_sha, base_sha):
        _require_sha(sha)
    seed = canonical({"base_sha": base_sha, "control_sha": control_sha,
                      "kind": "nightly-request-v1", "run_id": run_id,
                      "source_sha": source_sha})
    raw = bytearray(hashlib.sha256(seed).digest()[:16])
    raw[6] = (raw[6] & 0x0F) | 0x40
    raw[8] = (raw[8] & 0x3F) | 0x80
    text = raw.hex()
    return f"{text[:8]}-{text[8:12]}-{text[12:16]}-{text[16:20]}-{text[20:]}"


def nightly_inputs(run_id, control_sha, source_sha, base_sha):
    """Build the canonical 10-field full admission request for a scheduled nightly run."""
    request_id = nightly_request_id(run_id, control_sha, source_sha, base_sha)
    fields = {"base_sha": base_sha, "concern": "core", "kit_api": "1", "mode": "full",
              "platforms": "all", "purpose": "admission", "request_id": request_id,
              "selector": "all", "source_sha": source_sha}
    digest = hashlib.sha256(canonical(fields)).hexdigest()
    return dict(fields, request_digest=digest)


def nightly_title(run_id, attempt):
    """Match the public run-name emitted by source-ci.yml for a scheduled nightly run."""
    _require_run_id(str(run_id))
    if type(attempt) is not int or attempt < 1:
        raise ValueError("nightly-attempt")
    return f"kd/core/nightly/{run_id}/{attempt}"


def release_allowed(event, ref, inputs, release_sha=""):
    """Permit only default-branch release dispatches (or scheduled nightly) during freeze."""
    if event == "schedule":
        return ref == "refs/heads/main"
    if event != "workflow_dispatch" or ref != "refs/heads/main" or type(inputs) is not dict:
        return False
    if inputs.get("purpose") != "admission":
        return False
    mode = inputs.get("mode")
    if mode == "candidate":
        return True
    if (mode == "full" and inputs.get("concern") == "core"
            and inputs.get("platforms") == "all" and inputs.get("selector") == "all"
            and type(release_sha) is str and SHA_RE.fullmatch(release_sha) is not None
            and inputs.get("source_sha") == release_sha):
        return True
    return False


def enforce_release_freeze(environment, inputs):
    """Fail closed on non-release dispatches when UNIT_RELEASE_FREEZE is active."""
    flag = environment.get("UNIT_RELEASE_FREEZE", "")
    if flag in ("", "false"):
        return
    event = environment.get("GITHUB_EVENT_NAME", "")
    ref = environment.get("GITHUB_REF", "")
    release_sha = environment.get("UNIT_RELEASE_SHA", "")
    if not release_allowed(event, ref, inputs, release_sha):
        raise ValueError("unit-release-freeze")


def resolve_inputs(environment):
    """Return workflow_dispatch inputs or synthesize the scheduled nightly request."""
    if environment.get("GITHUB_EVENT_NAME") == "schedule":
        if environment.get("GITHUB_REF") != "refs/heads/main":
            raise ValueError("nightly-ref")
        if environment.get("UNIT_NIGHTLY_ENABLED", "") == "false":
            raise ValueError("nightly-disabled")
        return nightly_inputs(environment.get("GITHUB_RUN_ID", ""),
                              environment.get("GITHUB_SHA", ""),
                              environment.get("REVIEWED_SOURCE_SHA", ""),
                              environment.get("REVIEWED_BASE_SHA", ""))
    return json.loads(environment["UNIT_INPUTS"])
