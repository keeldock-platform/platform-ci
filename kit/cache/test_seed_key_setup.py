"""Owner script fixtures generate only temporary keys; gh is an isolated local stub."""

import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest

SCRIPT = Path(__file__).with_name("setup-seed-keys.sh")


class SeedKeySetupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.stub = self.root / "bin"
        self.stub.mkdir()
        command = self.stub / "gh"
        command.write_text("#!/usr/bin/env python3\nimport os,sys\n"
                           "assert sys.argv[1:3] == ['secret', 'set']\n"
                           "assert sys.stdin.buffer.read()\n"
                           "with open(os.environ['SEED_CALLS'], 'a') as f:\n"
                           "    f.write(' '.join(sys.argv[2:]) + '\\n')\n")
        command.chmod(0o700)
        self.calls = self.root / "calls"
        self.environment = dict(os.environ, PATH=str(self.stub) + os.pathsep + os.environ["PATH"],
                                SEED_CALLS=str(self.calls))
        self.environment.pop("CI", None)

    def invoke(self, output, environment=None):
        return subprocess.run(["bash", str(SCRIPT), "--owner-provision", str(output)],
                              env=environment or self.environment, capture_output=True, timeout=20)

    def test_separate_custody_and_private_file_modes_without_key_output(self):
        output = self.root / "owner-test-keys"
        result = self.invoke(output)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b"")
        self.assertEqual(result.stdout,
                         b"SEED_KEYS_PROVISIONED_REVIEW_PUBLIC_PIN_AND_RECOVERY_BACKUP\n")
        self.assertEqual(stat.S_IMODE(output.stat().st_mode), 0o700)
        for file in output.iterdir():
            self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o600)
            self.assertNotIn(file.read_bytes().strip(), result.stdout + result.stderr)
        calls = self.calls.read_text().splitlines()
        self.assertEqual(len(calls), 5)
        self.assertEqual(sum("CORE_SEED_KEY_HMAC " in call for call in calls), 2)
        self.assertTrue(all("--repo keeldock-platform/platform-ci" in call for call in calls))
        self.assertTrue(all("produce" in call for call in calls[:3]))
        self.assertTrue(all("restore" in call for call in calls[3:]))
        self.assertFalse(any("SIGNING_KEY" in call for call in calls[3:]))
        self.assertFalse(any("AGE_IDENTITY" in call for call in calls[:3]))
        self.assertEqual(list(self.root.glob(".seed-keys.*")), [])
        payload = self.root / "envelope"
        payload.write_bytes(b"temporary-test-envelope")
        signed = subprocess.run(["ssh-keygen", "-Y", "sign", "-f", str(output / "signing"),
                                 "-n", "seed-v1", str(payload)], capture_output=True)
        self.assertEqual(signed.returncode, 0)
        verify = ["ssh-keygen", "-Y", "verify", "-f", str(output / "allowed-signers"),
                  "-I", "seed-producer", "-n", "seed-v1", "-s", str(payload) + ".sig"]
        for content, succeeds in ((payload.read_bytes(), True), (b"tampered", False)):
            result = subprocess.run(verify, input=content, capture_output=True)
            self.assertEqual(result.returncode == 0, succeeds)

    def test_ci_existing_directory_and_symlink_refuse_before_generation_or_gh(self):
        existing = self.root / "existing"
        existing.mkdir()
        link = self.root / "link"
        link.symlink_to(existing)
        for output, environment in (
            (existing, self.environment), (link, self.environment),
            (self.root / "ci", dict(self.environment, CI="true")),
        ):
            result = self.invoke(output, environment)
            self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.calls.exists())
        self.assertEqual(list(self.root.glob(".seed-keys.*")), [])


if __name__ == "__main__":
    unittest.main()
