"""Unit candidate evidence adapter; full legacy admission stays the production default."""

from dataclasses import dataclass

from .manifest import Manifest, PLATFORMS, validate
from .verify import verify as verify_results


@dataclass(frozen=True, repr=False)
class Evidence:
    """Private inputs supplied by the trusted workflow composition, never job outputs."""

    manifest: Manifest
    results: list
    identity: dict
    expected_sha256: str


def verify(needs, evidence):
    """Validate an always-scheduled candidate final check without authorising cutover.

    preflight/plan/shared and every selected platform's aggregate job must explicitly succeed.
    Unselected platform jobs are absent, or explicitly skipped; neither supplies test evidence.
    Missing history is rejected during classification even for docs/no-native branches.
    """
    if type(evidence) is not Evidence or type(needs) is not dict:
        raise ValueError("unit-admission")
    data = validate(evidence.manifest, evidence.identity)
    platforms = {entry["Platform"] for entry in data["plan"]["Selected"]}
    required = {"preflight", "plan", "shared"} | {f"executor-{p}" for p in platforms}
    optional = {f"executor-{p}" for p in PLATFORMS}
    if not required <= set(needs) or not set(needs) <= required | optional:
        raise ValueError("unit-admission-needs")
    for name, outcome in needs.items():
        expected = "success" if name in required else "skipped"
        if type(outcome) is not dict or outcome.get("result") != expected:
            raise ValueError("unit-admission-upstream")
    verify_results(evidence.manifest, evidence.results, evidence.identity, evidence.expected_sha256)
