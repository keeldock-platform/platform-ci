"""One-use Linux quick requests and encrypted returns bind the same selection digest."""

import time
import re

from . import binding
from .. import feedback_request


def from_environment(environ, controls):
    values = {name: environ.get(variable, "") for name, variable in (
        ("control_sha", "CI_SHA"), ("source_sha", "REQUESTED_SOURCE_SHA"),
        ("base_sha", "REQUESTED_BASE_SHA"), ("reviewed_diff_sha256", "REQUESTED_FINGERPRINT"),
        ("base_branch", "REQUESTED_BASE_BRANCH"), ("repository_id", "SOURCE_REPOSITORY_ID"),
        ("run_id", "GITHUB_RUN_ID"), ("run_attempt", "GITHUB_RUN_ATTEMPT"))}
    if (any(controls["SHA_RE"].fullmatch(values[name]) is None
            for name in ("control_sha", "source_sha", "base_sha"))
            or controls["HEX64_RE"].fullmatch(values["reviewed_diff_sha256"]) is None
            or values["base_branch"] not in controls["BRANCHES"]
            or controls["DECIMAL_RE"].fullmatch(values["repository_id"]) is None
            or controls["DECIMAL_RE"].fullmatch(values["run_id"]) is None
            or values["run_attempt"] != "1"):
        raise controls["QuickRefusal"]("binding")
    return source_binding(values, environ, controls["QuickRefusal"])


def source_binding(source, environment, refusal):
    try:
        chosen = binding.read(environment, ("linux",))
        if chosen["scope"] == "full":
            return source
        selection_sha256 = binding.digest(chosen)
        fields = {
            "kind": "linux_quick", "concern": "core-linux-quick-return",
            "ci_repository_id": environment.get("GITHUB_REPOSITORY_ID", ""),
            "workflow_path": ".github/workflows/core-linux-quick-return.yml",
            "workflow_ref": "refs/heads/untrusted", "repository_id": source["repository_id"],
            "source_sha": source["source_sha"], "base_sha": source["base_sha"],
            "base_branch": source["base_branch"], "control_sha": source["control_sha"],
            "reviewed_diff_sha256": source["reviewed_diff_sha256"],
            "recipient_fingerprint": environment.get("KD_QUICK_ALLOWED_RECIPIENT_FINGERPRINT", ""),
            "nonce": environment.get("KD_QUICK_ALLOWED_NONCE", ""),
            "expiry": int(environment.get("KD_QUICK_ALLOWED_EXPIRY", "0")),
            "selection_sha256": selection_sha256,
        }
        request = feedback_request.create_request(fields, now=int(time.time()))
        if request["request_id"] != environment.get("KD_QUICK_REQUEST_ID"):
            raise ValueError("diagnostic-request-binding")
        return dict(source, selection_sha256=selection_sha256)
    except Exception:
        raise refusal("binding") from None


def context(value, source):
    if "selection_sha256" in source:
        return dict(value, selection_sha256=source["selection_sha256"])
    return value


def gate_records(record, environment, refusal):
    if record.get("schema_version") != 2:
        return None
    try:
        chosen = binding.read(environment, ("linux",))
        if chosen["scope"] != "diagnostic":
            raise ValueError
        expected = binding.record(environment, chosen)
        if (set(record) != set(expected) | {"selected_gates", "completed_gates", "gates"}
                or any(record[key] != expected[key] for key in expected)):
            raise ValueError
        names, outcomes = record["selected_gates"], record["gates"]
        if (type(names) is not list or not 1 <= len(names) <= 19 or len(names) != len(set(names))
                or type(outcomes) is not dict or set(outcomes) != set(names)
                or any(value not in ("passed", "failed", "not-run") for value in outcomes.values())
                or record["completed_gates"] != [name for name in names
                                                if outcomes[name] == "passed"]):
            raise ValueError
        if chosen["target_ids"]:
            if names != ["diagnostic_test_" + str(index + 1)
                         for index in range(len(chosen["target_ids"]))]:
                raise ValueError
        elif (len(names) < 15 or any(type(name) is not str
                                  or re.fullmatch(r"[a-z][a-z_]{0,47}", name) is None
                                  for name in names)):
            raise ValueError
        return names, outcomes, sum(value == "passed" for value in outcomes.values()), sum(
            value == "failed" for value in outcomes.values())
    except Exception:
        raise refusal("records") from None


def payload(meta, environment):
    chosen = binding.read(environment, ("linux",))
    if chosen["scope"] == "diagnostic":
        return dict(meta, selection={name: chosen[name] for name in
                                    ("scope", "platforms", "target_ids")},
                    selection_sha256=binding.digest(chosen))
    return meta
