"""Exercise real result-v1 owners in a clean pinned checkout using an offline test overlay."""

import argparse
import json
import os
from pathlib import Path
import subprocess

from kit.ci.unit_results.manifest import PLATFORMS, build
from kit.ci.unit_results.verify import verify
from .factory import classification, identity, plan, results


def verify_checkout(root):
    """Require the immutable patched owner; the descriptor baseline pin remains unchanged."""
    contract = json.loads(Path(__file__).parents[1].joinpath("protocol-owner.json").read_text())
    head = subprocess.check_output(["git", "--no-replace-objects", "-C", str(root),
                                    "rev-parse", "HEAD"], text=True, timeout=10).strip()
    dirty = subprocess.check_output(["git", "--no-replace-objects", "-C", str(root), "status",
                                     "--porcelain", "--untracked-files=all", "--ignored"],
                                    text=True, timeout=10)
    if head != contract["kit_sha"] or dirty or identity()["kit_sha"] != head:
        raise ValueError("unit-protocol-owner")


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
