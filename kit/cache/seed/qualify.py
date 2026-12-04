"""Check owner-supplied qualification evidence against the L9 open list; proposal only.

Never edits policy.json: a passing result is the evidence an owner-reviewed commit cites.
"""

import json
from pathlib import Path
import statistics
import sys

from .admission import BUCKETS, PILOT

MIN_PAIRS = 3
MIN_SAVING_SECONDS = 30
MIN_SAVING_RATIO = 0.05
MAX_DISK_MB = 4096
MAX_MEMORY_MB = 2048
MODES = {"none": ("denied", "denied"), "read_only": ("allowed", "denied"),
         "write_only": ("denied", "allowed")}


def service(evidence):
    modes = evidence.get("service_modes", {})
    return all(modes.get(name) == dict(restore=r, save=s) for name, (r, s) in MODES.items())


def miss_vs_denied(evidence):
    value = evidence.get("miss_vs_denied", {})
    return (value.get("empty_miss") == dict(outcome="success", matched_key="")
            and value.get("denied", {}).get("outcome") == "failure")


def publication(evidence):
    value = evidence.get("publication", {})
    return value.get("success_published") is True and value.get("failure_not_published") is True


def venue_result(item):
    cold, warm = item.get("cold_seconds", []), item.get("warm_seconds", [])
    saving = None
    if (min(len(cold), len(warm)) >= MIN_PAIRS
            and all(x > 0 for x in cold) and all(x > 0 for x in warm)):
        saving = statistics.median(cold) - statistics.median(warm)
    return dict(
        native=item.get("native_extraction") is True and item.get("padding_bucket") in BUCKETS,
        bounds=0 < item.get("peak_disk_mb", 0) <= MAX_DISK_MB
        and 0 < item.get("peak_memory_mb", 0) <= MAX_MEMORY_MB,
        benefit=saving is not None and saving >= MIN_SAVING_SECONDS
        and saving >= MIN_SAVING_RATIO * statistics.median(cold),
        saving_seconds=saving)


def judge(evidence):
    """Return per-gate results and the venues an owner may list as qualified."""
    gates = dict(service_roles=service(evidence), miss_vs_denied=miss_vs_denied(evidence),
                 publication=publication(evidence))
    venues = {name: venue_result(item) for name, item in evidence.get("venues", {}).items()}
    shared = all(gates.values())
    passed = [name for name, r in venues.items() if shared and all(
        r[key] for key in ("native", "bounds", "benefit"))]
    if "macos-intel" in passed and "windows" not in passed:
        passed.remove("macos-intel")
    if any(name not in PILOT for name in passed) and not all(p in passed for p in PILOT):
        passed = [name for name in passed if name in PILOT]
    return dict(gates=gates, venues=venues, proposed_qualified_venues=sorted(passed))


def main(argv):
    result = judge(json.loads(Path(argv[1]).read_text()))
    print(json.dumps(result, sort_keys=True, indent=1))
    return 0 if result["proposed_qualified_venues"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
