"""Immutable private expected work derived from the canonical planner's Selected entries."""

import hashlib
import json
import re
from dataclasses import dataclass
from kit.ci.machines.catalog import FULL

MAX_WORK = 16384
MAX_BYTES = 8 * 1024 * 1024
# Canonical result-v1 vocabulary; native qualification remains required for every venue.
PLATFORMS = frozenset(("linux-debian", "linux-arch", "macos-arm64", "macos-x64",
                       "windows-x64", "windows-arm64", "web-linux", "server-linux-x64",
                       "server-linux-arm64", "ios-simulator", "android-emulator"))
IDENTITY_KEYS = frozenset(("concern", "source_sha", "base_sha", "control_sha", "kit_sha",
                           "composition_sha256", "selector_sha256", "request_id", "ci_repo",
                           "workflow_id", "run_id", "attempt", "url", "purpose"))


def canonical(value):
    """Canonical private bytes; never write these to workflow outputs or logs."""
    try:
        raw = json.dumps(value, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=True, allow_nan=False).encode("ascii")
    except (ValueError, TypeError, RecursionError):
        raise ValueError("unit-manifest-encoding") from None
    if len(raw) > MAX_BYTES:
        raise ValueError("unit-manifest-size")
    return raw


def validate_identity(identity):
    """Require the complete current hosted admission tuple, including caller/run identity."""
    if type(identity) is not dict or set(identity) != IDENTITY_KEYS:
        raise ValueError("unit-identity")
    patterns = {"source_sha": r"[a-f0-9]{40}", "base_sha": r"[a-f0-9]{40}",
                "control_sha": r"[a-f0-9]{40}", "kit_sha": r"[a-f0-9]{40}",
                "composition_sha256": r"[a-f0-9]{64}", "selector_sha256": r"[a-f0-9]{64}",
                "workflow_id": r"[1-9][0-9]{0,18}", "run_id": r"[1-9][0-9]{0,18}",
                "request_id": r"[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}"
                              r"-[a-f0-9]{12}",
                "ci_repo": r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+",
                "concern": r"[a-z][a-z0-9-]{0,63}"}
    for key, pattern in patterns.items():
        if type(identity[key]) is not str or re.fullmatch(pattern, identity[key]) is None:
            raise ValueError("unit-identity")
    if (type(identity["attempt"]) is not int or identity["attempt"] < 1
            or identity["purpose"] != "admission"):
        raise ValueError("unit-identity")
    url = f'https://github.com/{identity["ci_repo"]}/actions/runs/{identity["run_id"]}'
    if identity["url"] != url:
        raise ValueError("unit-identity")


def _entries(plan):
    if type(plan) is not dict or type(plan.get("Selected")) is not list:
        raise ValueError("unit-plan")
    entries = plan["Selected"]
    if not 0 < len(entries) <= MAX_WORK or type(plan.get("FullFallback")) is not bool:
        raise ValueError("unit-plan")
    seen = set()
    for entry in entries:
        _entry(entry)
        key = tuple(entry[k] for k in ("ID", "Platform", "Variant", "Shard"))
        key += (entry.get("Venue"),)
        if key in seen:
            raise ValueError("unit-plan-duplicate")
        seen.add(key)
    return entries


def _entry(entry):
    fields = ("ID", "Unit", "Check", "Platform", "Variant", "Shard")
    if type(entry) is not dict or any(type(entry.get(k)) is not str for k in fields):
        raise ValueError("unit-plan-entry")
    if (not all(entry[k] for k in fields[:4]) or entry["Platform"] not in PLATFORMS
            or type(entry.get("Commands")) is not list or not entry["Commands"]
            or type(entry.get("Tests")) is not list):
        raise ValueError("unit-plan-entry")
    if "Venue" in entry and (type(entry["Venue"]) is not str or entry["Venue"] not in FULL):
        raise ValueError("unit-plan-venue")
    executions = ("shared", "portable", "native", "browser")
    if "Execution" in entry and entry["Execution"] not in executions:
        raise ValueError("unit-plan-execution")
    if "BudgetSeconds" in entry and (type(entry["BudgetSeconds"]) is not int
                                    or not 1 <= entry["BudgetSeconds"] <= 21600):
        raise ValueError("unit-plan-budget")


def _classification(classification, entries):
    if (type(classification) is not dict
            or set(classification) != {"kind", "history_complete", "paths_verified"}
            or classification["history_complete"] is not True
            or classification["paths_verified"] is not True
            or classification["kind"] not in ("work", "docs-only", "no-native-work")):
        raise ValueError("unit-classification")
    if classification["kind"] == "docs-only":
        if any(e["Check"] not in ("format", "lint", "types", "security") for e in entries):
            raise ValueError("unit-classification")
    if classification["kind"] == "no-native-work":
        if any(e["Platform"] != "web-linux" for e in entries):
            raise ValueError("unit-classification")


@dataclass(frozen=True, repr=False)
class Manifest:
    """Private immutable snapshot. Construct through build; authenticate before deserialisation."""

    payload: bytes

    def data(self):
        """Return a detached copy inside the source boundary only."""
        return json.loads(self.payload)

    @property
    def sha256(self):
        return hashlib.sha256(self.payload).hexdigest()


def build(plan, identity, classification):
    """Snapshot an already validated canonical plan and trusted policy classification."""
    validate_identity(identity)
    entries = _entries(plan)
    _classification(classification, entries)
    return Manifest(canonical({"plan": plan, "identity": identity,
                               "classification": classification}))


def validate(manifest, identity, expected_sha256=None):
    """Recheck a recovered sealed manifest against independently supplied current authority."""
    validate_identity(identity)
    if type(manifest) is not Manifest or type(manifest.payload) is not bytes:
        raise ValueError("unit-manifest")
    if len(manifest.payload) > MAX_BYTES:
        raise ValueError("unit-manifest-size")
    if expected_sha256 is not None and manifest.sha256 != expected_sha256:
        raise ValueError("unit-manifest-binding")
    try:
        data = manifest.data()
    except (ValueError, UnicodeError, RecursionError):
        raise ValueError("unit-manifest") from None
    if (type(data) is not dict or set(data) != {"plan", "identity", "classification"}
            or data["identity"] != identity or canonical(data) != manifest.payload):
        raise ValueError("unit-manifest-binding")
    entries = _entries(data["plan"])
    _classification(data["classification"], entries)
    return data


def work_binding(manifest, slot):
    """Bind canonical result-v1 work evidence without changing the run selector identity."""
    data = manifest.data()
    if type(slot) is not str or re.fullmatch(r"s[0-9]{5}", slot) is None:
        raise ValueError("unit-slot")
    if int(slot[1:]) >= len(data["plan"]["Selected"]):
        raise ValueError("unit-slot")
    return {"manifest_sha256": manifest.sha256, "slot": slot}
