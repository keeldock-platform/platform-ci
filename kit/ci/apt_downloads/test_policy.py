"""Refuse unofficial fallback and preserve signed distribution inputs."""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apt_downloads import client, install, policy


class DownloadPolicyTests(unittest.TestCase):
    def test_workflow_apt_jobs_use_the_same_public_download_owner(self):
        workflows = Path(__file__).resolve().parents[3] / ".github/workflows"
        for name, count in (("desktop-tauri-smoke", 1), ("core-dependency-checks", 2),
                            ("devlane-encrypted", 2)):
            text = (workflows / (name + ".yml")).read_text()
            self.assertEqual(text.count("kit/ci/apt_downloads/install.py 1050"), count)
            self.assertNotIn("apt-get", text)

    def test_official_archives_only_and_preserve_signed_pockets(self):
        self.assertEqual(policy.ARCHIVES, ("https://archive.ubuntu.com/ubuntu",
                                          "https://us.archive.ubuntu.com/ubuntu"))
        value = ("URIs: http://us-west-2.ec2.archive.ubuntu.com/ubuntu\n"
                 "Suites: noble noble-updates\nSigned-By: /keys/ubuntu.gpg\n")
        for fallback, expected in enumerate(policy.ARCHIVES):
            result = policy.sources(value, bool(fallback))
            self.assertIn("URIs: " + expected, result)
            self.assertEqual(result.splitlines()[1:], value.splitlines()[1:])
        other = ("https://ports.ubuntu.com/ubuntu-ports "
                 "http://security.ubuntu.com/ubuntu http://deb.debian.org/debian "
                 "https://archive.ubuntu.com.attacker.invalid/ubuntu")
        self.assertEqual(policy.sources(other, True), other)

    def test_retry_config_applies_to_both_source_formats_and_is_idempotent(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "sources.list.d").mkdir()
            for path in (root / "sources.list", root / "sources.list.d/ubuntu.sources"):
                path.write_text("http://us-west-2.ec2.archive.ubuntu.com/ubuntu noble main\n")
            policy.configure(root)
            policy.configure(root)
            config = (root / "apt.conf.d/80-ci-downloads").read_text()
            self.assertIn('Acquire::Retries "5"', config)
            self.assertIn('Acquire::http::Timeout "20"', config)
            self.assertIn('Acquire::https::Timeout "20"', config)
            self.assertNotIn("Trusted", config)
            self.assertNotIn("AllowUnauthenticated", config)
            policy.configure(root, fallback=True)
            self.assertIn(policy.ARCHIVES[1], (root / "sources.list").read_text())

    def test_bounded_fallback_requires_success_and_preserves_packages(self):
        with patch.object(install, "configure") as configure, \
                patch.object(install, "run", side_effect=[0, 124, 0, 0]) as run:
            self.assertEqual(install.install(["libgtk-3-dev"], 900), 0)
        self.assertEqual(configure.call_args_list[0].kwargs, {"fallback": False})
        self.assertEqual(configure.call_args_list[1].kwargs, {"fallback": True})
        self.assertEqual(run.call_args_list[1].args[0], run.call_args_list[3].args[0])
        self.assertIn("libgtk-3-dev", run.call_args_list[3].args[0])
        self.assertLess(sum(call.args[1] for call in run.call_args_list) + 20, 900)
        with patch.object(install, "configure"), \
                patch.object(install, "run", return_value=124) as run:
            self.assertEqual(install.install(["libgtk-3-dev"], 900), 124)
            self.assertEqual(run.call_count, 2)

    def test_cleanup_failure_cannot_trigger_another_attempt(self):
        capture = type("Capture", (), {})()
        capture.records = [dict(exit=124, cleanup_complete=False, readers_joined=False)]
        calls = []
        def run(argv, *args, **kwargs):
            calls.append(argv)
            if "--with-deps" in argv:
                raise AssertionError("fixture cleanup failure")
        capture.run = run
        with self.assertRaises(AssertionError):
            client.browsers(capture, Path("state"), Path("cli"), Path("cache"))
        self.assertEqual(len(calls), 2)

    def test_supervisor_timeout_keeps_exit_and_confirmed_cleanup(self):
        capture = type("Capture", (), {})()
        record = dict(exit=124, cause="", cleanup_complete=True, readers_joined=True)
        capture.records = [record]
        def timed_out(*args, **kwargs):
            raise AssertionError("fixture supervised timeout")
        capture.run = timed_out
        with self.assertRaises(AssertionError):
            client.supervised(capture, ["fixed-public-wrapper"], Path("state"), 5)
        self.assertEqual(record["exit"], 124)
        self.assertEqual(record["original_cause"], "timeout")
        self.assertTrue(record["cleanup_complete"] and record["readers_joined"])

    def test_supervisor_refusal_is_not_a_download_retry(self):
        capture = type("Capture", (), {})()
        capture.records = [dict(exit=125, cleanup_complete=True, readers_joined=True)]
        commands = []
        def run(argv, *args, **kwargs):
            commands.append(argv)
            if "--with-deps" in argv:
                raise AssertionError("fixture supervisor refusal")
        capture.run = run
        with self.assertRaises(AssertionError):
            client.browsers(capture, Path("state"), Path("cli"), Path("cache"))
        self.assertEqual(len(commands), 2)

    def test_apt_cleanup_exception_cannot_be_retried(self):
        with patch.object(install, "configure") as configure, \
                patch.object(install, "run", side_effect=RuntimeError("cleanup")):
            with self.assertRaises(RuntimeError):
                install.install(["libgtk-3-dev"], 900)
        self.assertEqual(configure.call_count, 1)

    def test_browser_timeout_has_exactly_one_clean_official_fallback(self):
        capture = type("Capture", (), {})()
        capture.records = []
        commands = []
        def run(argv, *args, **kwargs):
            commands.append(argv)
            if "--with-deps" in argv and len(commands) == 2:
                capture.records.append(dict(exit=124, cause="", cleanup_complete=True,
                                            readers_joined=True))
                raise AssertionError("fixture timeout")
        capture.run = run
        client.browsers(capture, Path("state"), Path("cli"), Path("cache"))
        self.assertEqual(len(commands), 4)
        self.assertEqual(commands[0][-1], "0")
        self.assertEqual(commands[2][-1], "1")
        self.assertEqual(commands[1], commands[3])
        self.assertEqual(capture.records[0]["original_cause"], "timeout")


if __name__ == "__main__":
    unittest.main()
