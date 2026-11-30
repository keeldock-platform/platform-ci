"""Credential-free Windows-only experiment; reuse the maintained capture/seal scheme."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import three_platform as shared

STEPS = ("kit-eval", "source-eval", "roots-outside") + tuple(
    tool + "-" + check for tool in ("git", "ssh")
    for check in ("lookup", "fixed", "eval", "outside", "links", "acl", "trusted")) + (
    "kit-head", "kit-ledger", "fixture-key", "fixture-signed", "verify-default", "kit-head-long-temp", "verify-long-temp")


def public_statuses(details):
    assert type(details) is dict and details["kit_sha"] == shared.KIT_SHA
    steps = details["steps"]
    assert type(steps) is dict and set(steps) <= set(STEPS)
    assert all(type(value) is dict for value in steps.values())
    return [(name, steps.get(name, {}).get("pass") is True) for name in STEPS]


def main():
    assert os.name == "nt"
    assert os.environ.get("GITHUB_REPOSITORY") == "keeldock-platform/platform-ci"
    assert os.environ.get("GITHUB_REF") == "refs/heads/exp/windows-verifier-authority-1130"
    assert os.environ.get("GITHUB_EVENT_NAME") == "push"
    assert not any(os.environ.get(key) for key in ("SOURCE_READ_01", "SOURCE_MAP", "SOURCE_READER_TOKEN"))
    state = Path(os.environ["RUNNER_TEMP"]) / "three-platform"
    state.mkdir(mode=0o700)
    capture = shared.Capture(state / "capture")
    passed = False
    sealed = False
    try:
        capture.run([sys.executable, "-B", str(shared.ROOT / "kit/ci/test_windows_verifier_preflight.py")], state)
        marker = hashlib.sha256(("windows-verifier-preflight:" + os.environ["GITHUB_RUN_ID"]).encode()).hexdigest()
        probe = "import sys,base64; value=" + repr(marker) + "; print(value); print('::error::'+value); print('\\x1b[31m'+value+'\\x1b[0m'); print(base64.b64encode(value.encode()).decode()); print(value,file=sys.stderr); sys.exit(7)"
        index = len(capture.records)
        capture.run([sys.executable, "-c", probe], state, expected=7)
        for suffix in ("stdout", "stderr"):
            assert marker.encode() in (capture.directory / (str(index) + "." + suffix)).read_bytes()
        print("QUAL capture PASS", flush=True)
        kit, unused_binary = shared.prepare_bridge(capture, state)
        target = kit / "internal/github/platform_preflight_windows_test.go"
        shutil.copyfile(shared.ROOT / "kit/ci/verifier_probe/verifier_windows_test.go", target)
        capture.run(["go", "test", "-count=1", "-timeout=9m", "./internal/github", "-run", "^TestPlatformVerifierPreflight$",
                     "-args", "-platform-preflight-state=" + str(state)], kit, timeout=570)
        report = capture.directory / "preflight-details.json"
        assert report.is_file() and not report.is_symlink() and report.stat().st_size <= 2 * 1024 * 1024
        statuses = public_statuses(json.loads(report.read_text()))
        for name, result in statuses:
            print("QUAL " + name + (" PASS" if result else " FAIL"), flush=True)
        passed = all(result for unused_name, result in statuses)
    except Exception:
        print("QUAL preflight-bootstrap FAIL", flush=True)
    finally:
        # Only diagnostics enter capture. Throwaway key and synthetic source never do.
        for name in ("private-key", "private-fixture"):
            path = state / name
            if path.exists():
                try:
                    shared.remove_tree(path)
                except Exception:
                    passed = False
                    print("QUAL fixture-cleanup FAIL", flush=True)
        try:
            binding = {key: os.environ.get(key) for key in ("GITHUB_SHA", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "RUNNER_OS")}
            binding.update(mode="windows-verifier-preflight", source_acquisition="not-run", kit_sha=shared.KIT_SHA)
            shared.seal(capture, state, shared.RECIPIENT, binding)
            sealed = True
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
                output.write("sealed=true\n")
            print("QUAL seal PASS", flush=True)
        except Exception:
            print("QUAL seal FAIL", flush=True)
    return 0 if passed and sealed else 1


if __name__ == "__main__":
    try:
        result = main()
    except Exception:
        print("QUAL preflight-bootstrap FAIL", flush=True)
        result = 1
    raise SystemExit(result)
