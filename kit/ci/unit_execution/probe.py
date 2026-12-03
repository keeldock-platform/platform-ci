"""Source-free hosted capture probe; success is fixture evidence, never source admission."""

from pathlib import Path
import platform
import sys
from tempfile import TemporaryDirectory

from kit.ci.unit_execution.native import Gate, Runtime, run
from kit.ci.unit_execution.policy import Budget, Request
from kit.ci.unit_execution.tests.factory import Hooks
from kit.ci.unit_results import manifest
from kit.ci.unit_results.matrix import matrix
from kit.ci.unit_results.tests import factory


def probe(directory):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    import three_platform as owner

    venues = {"Linux": "server-linux-x64", "Windows": "windows-x64", "Darwin": "macos-arm64"}
    venue = venues[platform.system()]
    if platform.machine().lower() in ("x86_64", "amd64") and venue == "macos-arm64":
        venue = "macos-x64"
    if platform.machine().lower() in ("aarch64", "arm64") and venue == "server-linux-x64":
        venue = "server-linux-arm64"
    if platform.machine().lower() == "arm64" and venue == "windows-x64":
        venue = "windows-arm64"
    with TemporaryDirectory(dir=directory) as temporary:
        root = Path(temporary).resolve()
        project = root / "project"
        project.mkdir()
        plan = factory.plan(2, venue)
        command = dict(cwd=".", argv=[sys.executable, "-c",
                                      "print('synthetic-capture-canary'); raise SystemExit(7)"])
        for entry in plan["Selected"]:
            entry["Commands"] = [command]
        expected = manifest.build(plan, factory.identity(), factory.classification())
        row = matrix(expected, batch_size=2)["include"][0]
        request = Request(expected, factory.identity(), expected.sha256, row["slot"], venue, row)
        capture = owner.Capture(root / "capture")
        runtime = Runtime(project, capture, dict(s00000=Budget(10), s00001=Budget(10)), Hooks())
        gate = Gate(request.identity, request.digest,
                    dict(preflight="success", plan="success", shared="success"), dict(row))
        result = run(request, gate, runtime)
        require_capture(result, capture)
        owner.cleanup_run(capture, project, False, True)


def require_capture(result, capture):
    if result["passed"] or [item["state"] for item in result["outcomes"]] != ["failed", "blocked"]:
        raise ValueError("unit-probe-outcome")
    record = result["outcomes"][0]["records"][0]
    if (record["exit"] != 7 or record["cause"] or not record["cleanup_complete"]
            or not record["readers_joined"] or len(capture.records) != 1):
        raise ValueError("unit-probe-capture")
    output = (capture.directory / "0.stdout").read_bytes()
    if b"synthetic-capture-canary" not in output:
        raise ValueError("unit-probe-canary")


def main():
    try:
        if len(sys.argv) != 2:
            raise ValueError("unit-probe-directory")
        probe(Path(sys.argv[1]))
    except Exception:
        print("unit-native-fixture failed")
        return 1
    print("unit-native-fixture passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
