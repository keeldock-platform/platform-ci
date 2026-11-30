import contextlib
import io
import os
import stat
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import three_platform as subject


class QualificationTests(unittest.TestCase):
    def test_both_streams_and_original_failure_are_retained(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            capture = subject.Capture(root / "capture")
            with contextlib.redirect_stdout(io.StringIO()) as public:
                with self.assertRaises(AssertionError):
                    capture.run([sys.executable, "-c", "import sys; print('private-out'); print('private-error', file=sys.stderr); sys.exit(9)"], root)
            self.assertEqual(public.getvalue(), "")
            self.assertEqual(capture.records[0]["exit"], 9)
            self.assertIn(b"private-out", (capture.directory / "0.stdout").read_bytes())
            self.assertIn(b"private-error", (capture.directory / "0.stderr").read_bytes())

    def test_exact_object_acquisition_and_synthetic_child_capture(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            seed = root / "seed"
            seed.mkdir()
            capture = subject.Capture(root / "capture")
            canary = "0123456789abcdef" * 4
            subject.fixture(seed, canary)
            capture.run(["git", "init", "--quiet"], seed)
            capture.run(["git", "add", "."], seed)
            capture.run(["git", "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "fixture"], seed)
            sha = capture.run(["git", "rev-parse", "HEAD"], seed).decode().strip()
            project = root / "project"
            subject.acquire(capture, seed, project, sha)
            capture.run([sys.executable, "probe.py"], project, expected=7)
            record = str(len(capture.records) - 1)
            self.assertEqual((capture.directory / (record + ".stderr")).read_bytes().count(canary.encode()), 2)
            self.assertNotIn("[remote", (project / ".git/config").read_text())
            with self.assertRaises(AssertionError):
                subject.acquire(capture, seed, root / "bad", "main")
            with self.assertRaises(AssertionError):
                subject.acquire(capture, seed, root / "missing", "0" * 40)

    def test_seal_refuses_wrong_recipient_and_preexisting_upload(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            capture = subject.Capture(root / "capture")
            with self.assertRaises(AssertionError):
                subject.seal(capture, root, "wrong-recipient", {})
            (root / "upload").mkdir()
            with self.assertRaises(FileExistsError), patch.object(subject, "install_age") as download:
                subject.seal(capture, root, subject.RECIPIENT, {})
            download.assert_not_called()

    def test_project_environment_omits_output_channels_and_credentials(self):
        with patch.dict(os.environ, {"SOURCE_READ_01": "sensitive", "GITHUB_ENV": "channel", "NODE_OPTIONS": "preload"}):
            env = subject.clean_environment()
        self.assertNotIn("SOURCE_READ_01", env)
        self.assertNotIn("GITHUB_ENV", env)
        self.assertNotIn("NODE_OPTIONS", env)

    def test_cleanup_removes_windows_read_only_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            tree = Path(temporary) / "tree"
            tree.mkdir()
            file = tree / "object"
            file.write_bytes(b"fixture")
            file.chmod(stat.S_IREAD)
            subject.remove_tree(tree)
            self.assertFalse(tree.exists())

    def test_source_mode_refuses_branch_pr_or_debug_before_access(self):
        base = {"VALIDATION_MODE": "source", "GITHUB_REPOSITORY": "keeldock-platform/platform-ci",
                "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF": "refs/heads/experiment",
                "GITHUB_REF_TYPE": "branch", "GITHUB_RUN_ATTEMPT": "1"}
        for update in ({}, {"GITHUB_EVENT_NAME": "pull_request"}, {"RUNNER_DEBUG": "1"}):
            with patch.dict(os.environ, dict(base, **update), clear=True):
                with self.assertRaises(AssertionError), patch.object(subject, "SourceLease") as acquisition:
                    subject.execute()
                acquisition.assert_not_called()

    def test_output_budget_and_timeout_remain_failures(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            capture = subject.Capture(root / "capture")
            with patch.object(subject, "CAPTURE_LIMIT", 1024):
                with self.assertRaises(AssertionError):
                    capture.run([sys.executable, "-c", "print('x' * 2048)"], root)
            self.assertEqual(capture.records[-1]["cause"], "output_limit")
            with self.assertRaises(AssertionError):
                capture.run([sys.executable, "-c", "import time; time.sleep(30)"], root, timeout=0.1)
            self.assertEqual(capture.records[-1]["cause"], "timeout")

    def test_launch_failure_does_not_block_subsequent_capture_or_sealing(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            capture = subject.Capture(root / "capture")
            with self.assertRaises(OSError):
                capture.run([str(root / "absent-executable")], root)
            self.assertEqual(capture.records[0]["cause"], "launch")
            self.assertIsNone(capture.records[0]["exit"])
            self.assertIn(b"next", capture.run([sys.executable, "-c", "print('next')"], root))
            self.assertEqual(capture.records[1]["exit"], 0)

    def test_unreviewed_acquisition_fixture_cannot_be_rewritten(self):
        with self.assertRaises(AssertionError):
            subject.portable_acquisition_fixture(b"unreviewed upstream test")


if __name__ == "__main__":
    unittest.main()
