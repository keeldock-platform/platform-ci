from pathlib import Path
import hashlib
import json
import os
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import windows_verifier_preflight as subject
import three_platform as bridge


PIN = "a" * 40


class PublicStatusesTests(unittest.TestCase):
    def test_only_fixed_names_and_boolean_outcomes_leave_details(self):
        details = {"kit_sha": PIN, "steps": {
            name: {"pass": True, "details": {"private-fixture": "do-not-publish"}} for name in subject.STEPS}}
        statuses = subject.public_statuses(details, PIN)
        self.assertEqual(statuses, [(name, True) for name in subject.STEPS])
        self.assertNotIn("do-not-publish", repr(statuses))
        details["steps"][subject.STEPS[0]]["pass"] = 1
        self.assertFalse(subject.public_statuses(details, PIN)[0][1])

    def test_missing_steps_cannot_pass(self):
        self.assertTrue(all(not passed for name, passed in subject.public_statuses({"kit_sha": PIN, "steps": {}}, PIN)))

    def test_unknown_step_or_wrong_pin_refuses(self):
        for data in ({"kit_sha": "wrong", "steps": {}}, {"kit_sha": PIN, "steps": {"untrusted-label": {}}}):
            with self.assertRaises(AssertionError):
                subject.public_statuses(data, PIN)


class WindowsBridgeContinuationTests(unittest.TestCase):
    def exercise(self, report, rejected=False):
        # Reproduce the decrypted 0..15 command shape without any native tools:
        # helpers 0..2, intentional refusal 13, successful preflight command 15.
        payload = (b'Git: "/trusted/git", CredentialHelper: "/trusted/helper"\n' * 3)
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary)

            class CompletedCapture:
                def __init__(self):
                    self.directory = state / "capture"
                    self.directory.mkdir()
                    self.records = [dict(exit=0, cause="", cleanup_complete=True, readers_joined=True)
                                    for unused in range(3)]

                def run(self, argv, cwd, expected=0, timeout=120):
                    index = len(self.records)
                    self.records.append(dict(argv=argv, exit=expected, cause="",
                                             cleanup_complete=True, readers_joined=True))
                    if argv[:2] == ["go", "version"]:
                        return b"go version go1.27.4 fixture\n"
                    if argv[:2] == ["git", "checkout"]:
                        (cwd / "cmd").mkdir()
                        (cwd / "internal/acquire").mkdir(parents=True)
                        (cwd / "internal/github").mkdir()
                        (cwd / "internal/acquire/acquire_test.go").write_bytes(payload)
                    if argv[:2] == ["git", "rev-parse"]:
                        return bridge.KIT_SHA.encode() + b"\n"
                    if expected == 1:
                        (self.directory / (str(index) + ".stderr")).write_bytes(b"FAIL REPOSITORY\n")
                    if any(arg.startswith("-platform-preflight-state=") for arg in argv):
                        (state / "private-key").mkdir()
                        (state / "private-fixture").mkdir()
                        (self.directory / "preflight-details.json").write_text(json.dumps(report))
                    return b""

            capture = CompletedCapture()
            windows = SimpleNamespace(name="nt", chmod=os.chmod)
            with patch.object(bridge, "os", windows), patch.object(
                    bridge, "ACQUISITION_TEST_SHA256", hashlib.sha256(payload).hexdigest()):
                if rejected:
                    with self.assertRaises(AssertionError):
                        bridge.prepare_bridge(capture, state)
                else:
                    kit, binary = bridge.prepare_bridge(capture, state)
                    self.assertEqual(kit, state / "public-kit")
                    self.assertEqual(binary, state / "trusted-acquisition.exe")
            self.assertEqual(len(capture.records), 16)
            self.assertEqual(capture.records[13]["exit"], 1)
            self.assertEqual(capture.records[13]["purpose"], "bridge-negative-control")
            self.assertTrue(all(row["exit"] == 0 for i, row in enumerate(capture.records) if i != 13))
            self.assertEqual(capture.records[15]["exit"], 0)
            self.assertFalse((state / "public-kit/internal/github/platform_preflight_windows_test.go").exists())
            self.assertFalse((state / "private-key").exists())
            self.assertFalse((state / "private-fixture").exists())

    def test_successful_windows_manifest_and_report_complete_bridge(self):
        self.exercise({"kit_sha": bridge.KIT_SHA, "steps": {
            name: {"pass": True} for name in subject.STEPS}})

    def test_zero_exit_does_not_override_invalid_or_failed_report(self):
        complete = {name: {"pass": True} for name in subject.STEPS}
        for report in (
                {"kit_sha": "wrong", "steps": complete},
                {"kit_sha": bridge.KIT_SHA, "steps": {}},
                {"kit_sha": bridge.KIT_SHA, "steps": dict(complete, **{"verify-default": {"pass": False}})}):
            with self.subTest(report=report):
                self.exercise(report, rejected=True)


if __name__ == "__main__":
    unittest.main()
