"""Run synthetic tests through pinned kit owners without editing or installing the kit."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parent


def verify_checkout(root):
    """Require the exact reviewed owner files, including the working tree bytes."""
    contract = json.loads((ROOT / "owners.json").read_text())
    head = subprocess.check_output(
        ["git", "-C", str(root), "rev-parse", "HEAD"], text=True, timeout=10
    ).strip()
    if head != contract["kit_sha"]:
        raise ValueError("owner-revision")
    dirty = subprocess.check_output(
        ["git", "-C", str(root), "status", "--porcelain", "--untracked-files=all", "--ignored"],
        text=True, timeout=10
    )
    if dirty:
        raise ValueError("owner-dirty")
    for name, expected in contract["files"].items():
        path = root / name
        if path.is_symlink() or not path.is_file():
            raise ValueError("owner-file")
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise ValueError("owner-content")
    return contract


def run(root, output):
    """Run existing owner tests plus this lane's injected contract tests offline."""
    verify_checkout(root)
    output.mkdir(parents=True, exist_ok=True)
    overlay = {"Replace": {
        str(root / "internal/catalog/l0_contract_test.go"):
            str(ROOT / "tests/owners_test.go"),
    }}
    overlay_path = output / "owner-overlay.json"
    overlay_path.write_text(json.dumps(overlay) + "\n")
    environment = dict(os.environ, GOPROXY="off", GOSUMDB="off", GOTOOLCHAIN="local")
    environment.update(CI_UNIT_FIXTURES=str(ROOT / "tests/fixtures"), TMPDIR=str(output),
                       CI_KIT_ROOT=str(root))
    commands = {
        "schema-protocol": ["go", "test", "-mod=readonly", "-overlay=" + str(overlay_path),
                            "./internal/catalog", "./internal/protocol", "./schemas"],
        "graph-projection": ["node", "--test", str(ROOT / "tests/projection.test.cjs")],
    }
    results = {name: run_check(argv, root, output, environment)
               for name, argv in commands.items()}
    (output / "owner-results.json").write_text(json.dumps(results, indent=2) + "\n")
    return int(any(code != 0 for code in results.values()))


def run_check(argv, root, output, environment):
    """Missing tooling is a recorded failure, never a successful skipped test."""
    name = "schema-protocol" if argv[0] == "go" else "graph-projection"
    with (output / (name + ".log")).open("w") as log:
        if shutil.which(argv[0]) is None:
            log.write("FAIL tool-unavailable: " + argv[0] + "\n")
            return 1
        completed = subprocess.run(argv, cwd=root, env=environment, stdout=log,
                                   stderr=subprocess.STDOUT, timeout=120)
    return completed.returncode


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kit-root", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    try:
        code = run(args.kit_root.resolve(), args.output_dir.resolve())
    except ValueError as error:
        allowed = {"owner-revision", "owner-dirty", "owner-file", "owner-content"}
        reason = str(error) if str(error) in allowed else "owner-invalid"
        print("unit-owner-check FAIL " + reason)
        return 1
    except (OSError, subprocess.SubprocessError):
        print("unit-owner-check FAIL prerequisites-or-execution")
        return 1
    print("unit-owner-check " + ("PASS" if code == 0 else "FAIL owner-tests"))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
