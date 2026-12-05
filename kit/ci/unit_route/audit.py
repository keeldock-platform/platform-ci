"""Always-final necessary public completeness, using the existing opaque receipt owner."""

import json
import os
from pathlib import Path

from kit.ci.unit_results import public


def verify(needs, current, root):
    required = ("preflight", "plan", "shared", "execute")
    if any(needs.get(name, {}).get("result") != "success" for name in required):
        raise ValueError("unit-upstream")
    outputs = needs["plan"]["outputs"]
    expected = {"include": []}
    for name in ("shared", "execute"):
        partition = json.loads(outputs[name])
        if type(partition) is not dict or set(partition) != {"include"}:
            raise ValueError("unit-public-matrix")
        expected["include"].extend(row["work"] for row in partition["include"])
    current = dict(current, manifest_sha256=outputs["manifest_sha256"])
    files = list(root.rglob("*"))
    if len(files) > 496 or any(path.is_symlink() for path in files):
        raise ValueError("unit-public-files")
    receipts = []
    for path in files:
        if path.is_file():
            if path.name != "receipt.json" or not 0 < path.stat().st_size <= 8192:
                raise ValueError("unit-public-files")
            receipts.append(json.loads(path.read_bytes()))
    public.verify(expected, receipts, current,
                  {name: needs[name]["result"] for name in required[:3]})


def main():
    try:
        current = dict(source_sha=os.environ["SOURCE_SHA"], base_sha=os.environ["BASE_SHA"],
                       control_sha=os.environ["GITHUB_SHA"], run_id=os.environ["GITHUB_RUN_ID"],
                       attempt=int(os.environ["GITHUB_RUN_ATTEMPT"]))
        verify(json.loads(os.environ["UNIT_NEEDS"]), current, Path("unit-receipts"))
    except (KeyError, ValueError, TypeError, OSError):
        print("UNIT_COMPLETENESS_FAILED")
        return 1
    print("UNIT_COMPLETENESS_PASSED_COORDINATOR_ADMISSION_REQUIRED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
