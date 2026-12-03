"""Exercise real result-v1 owners in a clean pinned checkout using an offline test overlay."""

import argparse
import json
import os
from pathlib import Path
import subprocess

from kit.ci.unit_results.manifest import PLATFORMS, build
from kit.ci.unit_results.verify import verify
from kit.ci.units.check_owners import verify_checkout
from .factory import classification, identity, plan, results


def run(root, output):
    """Keep generated fixture/results outside both repositories; never install or dispatch."""
    verify_checkout(root)
    output.mkdir(parents=True, exist_ok=True)
    records = []
    for platform in sorted(PLATFORMS):
        source = plan(2, platform)
        source["Selected"][0].update(Variant="light", Shard="1/2")
        source["Selected"][1].update(Variant="dark", Shard="2/2")
        expected = build(source, identity(), classification())
        envelopes = results(expected)
        verify(expected, envelopes, identity(), expected.sha256)
        records.extend(envelopes)
    fixture = output / "accepted-results.json"
    fixture.write_text(json.dumps(records) + "\n")
    overlay = output / "protocol-overlay.json"
    overlay.write_text(json.dumps({"Replace": {
        str(root / "internal/protocol/unit_results_contract_test.go"):
            str(Path(__file__).with_name("owner_contract_test.go"))}}) + "\n")
    environment = dict(os.environ, GOPROXY="off", GOSUMDB="off", GOTOOLCHAIN="local",
                       CI_UNIT_RESULTS=str(fixture), TMPDIR=str(output))
    with (output / "protocol.log").open("w") as log:
        result = subprocess.run(["go", "test", "-mod=readonly", "-overlay=" + str(overlay),
                                 "./internal/protocol", "./schemas"], cwd=root,
                                env=environment, stdout=log, stderr=subprocess.STDOUT, timeout=120)
    return result.returncode


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kit-root", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    try:
        code = run(args.kit_root.resolve(), args.output_dir.resolve())
    except (ValueError, OSError, subprocess.SubprocessError):
        code = 1
    print("unit-result-protocol " + ("PASS" if code == 0 else "FAIL"))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
