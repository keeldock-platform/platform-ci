"""Roll-up verdict: a full default run admits only when every machine job passed."""

import json
import os

# Every job that carries machines of the full list; each aggregates its own matrix legs.
GROUPS = ("core", "core-macos", "core-fedora", "core-arch", "core-debian", "core-opensuse")
FLAGS = ("native", "macos", "fedora", "arch", "debian", "opensuse")


def verify_unit_candidate(needs, evidence):
    """Exercise the exact unit contract while full admission remains the default entry point."""
    from kit.ci.unit_results.admission import verify as verify_candidate

    verify_candidate(needs, evidence)


def verify(needs):
    """Raise ValueError unless the validated selection is full and every group succeeded."""
    if type(needs) is not dict or type(needs.get("source-selection")) is not dict:
        raise ValueError("admission-needs")
    selection = needs["source-selection"]
    outputs = selection.get("outputs")
    if (selection.get("result") != "success" or type(outputs) is not dict
            or outputs.get("full") != "true" or outputs.get("targeted") != "false"
            or outputs.get("label") != "core"
            or any(outputs.get(flag) != "true" for flag in FLAGS)):
        raise ValueError("admission-scope")
    for group in GROUPS:
        record = needs.get(group)
        if type(record) is not dict or record.get("result") != "success":
            raise ValueError("admission-machine")
    if set(needs) != {"source-selection", *GROUPS}:
        raise ValueError("admission-needs")


def main(environment):
    verify(json.loads(environment["NEEDS"]))
    print("ADMISSION PASS all machines", flush=True)


if __name__ == "__main__":
    try:
        main(os.environ)
    except (ValueError, KeyError):
        raise SystemExit("FAIL admission") from None
