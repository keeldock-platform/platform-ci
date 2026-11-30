"""Credential-free, Windows-only synthetic SSH diagnostic; never dispatches source."""
import hashlib
import json
import os
from pathlib import Path
import sys
import three_platform as shared
import windows_verifier_preflight as preflight


def main():
    assert os.name == "nt"
    assert os.environ.get("GITHUB_REPOSITORY") == "keeldock-platform/platform-ci"
    assert os.environ.get("GITHUB_REF") == "refs/heads/exp/windows-verifier-authority-1130"
    assert os.environ.get("GITHUB_EVENT_NAME") == "push"
    assert not any(os.environ.get(key) for key in ("SOURCE_READ_01", "SOURCE_MAP", "SOURCE_READER_TOKEN"))
    for key in ("RUNNER_DEBUG", "ACTIONS_STEP_DEBUG", "ACTIONS_RUNNER_DEBUG"):
        assert os.environ.get(key, "").strip().lower() in ("", "0", "false")
    state = Path(os.environ["RUNNER_TEMP"]) / "three-platform"
    state.mkdir(mode=0o700)
    capture = shared.Capture(state / "capture")
    passed = sealed = False
    try:
        marker = hashlib.sha256(("windows-verifier-preflight:" + os.environ["GITHUB_RUN_ID"]).encode()).hexdigest()
        probe = "import sys,base64; value=" + repr(marker) + "; print(value); print('::error::'+value); print('\\x1b[31m'+value+'\\x1b[0m'); print(base64.b64encode(value.encode()).decode()); print(value,file=sys.stderr); sys.exit(7)"
        index = len(capture.records)
        capture.run([sys.executable, "-c", probe], state, expected=7)
        for suffix in ("stdout", "stderr"):
            assert marker.encode() in (capture.directory / (str(index) + "." + suffix)).read_bytes()
        print("QUAL capture PASS", flush=True)
        bridge_passed = False
        try:
            shared.prepare_bridge(capture, state)
            bridge_passed = True
        except Exception:
            # Preserve the existing refusal; inspect only the fixed diagnostic statuses.
            pass
        details = capture.directory / "preflight-details.json"
        diagnostic = capture.directory / "ssh-diagnostics.json"
        for path in (details, diagnostic):
            assert path.is_file() and not path.is_symlink() and path.stat().st_size <= 2 * 1024 * 1024
        assert json.loads(diagnostic.read_text())["complete"] is True
        statuses = preflight.public_statuses(json.loads(details.read_text()), shared.KIT_SHA)
        for name, result in statuses:
            print("QUAL " + name + (" PASS" if result else " FAIL"), flush=True)
        passed = bridge_passed and all(result for unused_name, result in statuses)
    except Exception:
        print("QUAL preflight-bootstrap FAIL", flush=True)
    finally:
        try:
            binding = {key: os.environ.get(key) for key in ("GITHUB_SHA", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "RUNNER_OS")}
            binding.update(mode="windows-ssh-diagnostic", source_acquisition="not-run", kit_sha=shared.KIT_SHA)
            shared.seal(capture, state, shared.RECIPIENT, binding)
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
                output.write("sealed=true\n")
            sealed = True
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
