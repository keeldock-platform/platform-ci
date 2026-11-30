"""Source-free regression for the pinned Windows signature-verifier toolchain."""
import json
from pathlib import Path
import shutil

STEPS = ("kit-eval", "source-eval", "roots-outside") + tuple(
    tool + "-" + check for tool in ("git", "ssh")
    for check in ("lookup", "fixed", "eval", "outside", "links", "acl", "trusted")) + (
    "kit-head", "kit-ledger", "fixture-key", "fixture-signed", "verify-default", "kit-head-long-temp", "verify-long-temp")


def public_statuses(details, kit_sha):
    assert type(details) is dict and details["kit_sha"] == kit_sha
    steps = details["steps"]
    assert type(steps) is dict and set(steps) <= set(STEPS)
    assert all(type(value) is dict for value in steps.values())
    return [(name, steps.get(name, {}).get("pass") is True) for name in STEPS]


def qualify(capture, state, kit, kit_sha, remove_tree):
    assets = (("verifier_windows_test.go", "platform_preflight_windows_test.go"),
              ("signature_parts_test.go", "platform_signature_parts_test.go"),
              ("ssh_diagnostics_windows_test.go", "platform_ssh_diagnostics_windows_test.go"))
    targets = [kit / "internal/github" / destination for source, destination in assets]
    assert all(not target.exists() for target in targets)
    try:
        report = capture.directory / "preflight-details.json"
        assert not report.exists() and not report.is_symlink()
        for (source, unused_destination), target in zip(assets, targets):
            shutil.copyfile(Path(__file__).parent / "verifier_probe" / source, target)
        capture.run(["go", "test", "-count=1", "-timeout=9m", "./internal/github",
                     "-run", "^(TestPlatformVerifierPreflight|TestPreflightSignatureParts)$", "-args",
                     "-platform-preflight-state=" + str(state),
                     "-platform-preflight-kit-sha=" + kit_sha], kit, timeout=570)
        assert report.is_file() and not report.is_symlink() and report.stat().st_size <= 2 * 1024 * 1024
        statuses = public_statuses(json.loads(report.read_text()))
        assert all(result for unused_name, result in statuses)
    finally:
        for target in targets:
            target.unlink(missing_ok=True)
        # The signing key and synthetic source never enter the capture archive.
        for name in ("private-key", "private-fixture"):
            path = state / name
            if path.exists():
                remove_tree(path)
