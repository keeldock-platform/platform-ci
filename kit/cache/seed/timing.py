"""Reduce a saved GitHub jobs listing to per-slot seconds; public data only, no network."""

import json
from datetime import datetime
from pathlib import Path
import sys

RESTORE_STEP = "Restore two opaque files only"


def _seconds(started, completed):
    if not started or not completed:
        return None
    parse = lambda text: datetime.fromisoformat(text.replace("Z", "+00:00"))
    return (parse(completed) - parse(started)).total_seconds()


def reduce(listing):
    slots = {}
    for job in listing["jobs"]:
        name = job.get("name", "")
        if not name.startswith("unit-") or job.get("conclusion") != "success":
            continue
        step = next((s for s in job.get("steps", []) if s.get("name") == RESTORE_STEP), None)
        slots[name[len("unit-"):]] = dict(
            job_seconds=_seconds(job.get("started_at"), job.get("completed_at")),
            restore_ran=step is not None and step.get("conclusion") == "success",
            restore_seconds=step and _seconds(step.get("started_at"), step.get("completed_at")))
    return slots


def main(argv):
    print(json.dumps(reduce(json.loads(Path(argv[1]).read_text())), sort_keys=True, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
