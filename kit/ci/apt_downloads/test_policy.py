"""Refuse unofficial fallback and preserve signed distribution inputs."""
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import ANY, Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apt_downloads import client, install, policy


class DownloadPolicyTests(unittest.TestCase):
    def test_delegated_transfer_attempts_actually_switch_official_archive(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "sources.list"
            source.write_text("deb mirror+file:/etc/apt/apt-mirrors.txt noble main\n")
            (root / "apt-mirrors.txt").write_text(
                "http://us-west-2.ec2.archive.ubuntu.com/ubuntu\n")
            transfers = []
            def configure(fallback):
                policy.configure(root, fallback)
            def run(argv, timeout):
                if argv[1] == "install":
                    transfers.append((source.read_text(), argv))
                    return 124 if len(transfers) == 1 else 0
                return 0
            with patch.object(install, "configure", side_effect=configure), \
                    patch.object(install, "run", side_effect=run):
                self.assertEqual(install.install(["libgtk-3-dev"], 900), 0)
            self.assertEqual([text for text, argv in transfers],
                             ["deb " + archive + " noble main\n" for archive in policy.ARCHIVES])
            self.assertEqual(transfers[0][1], transfers[1][1])

    def test_debian_arm_and_android_libraries_share_the_same_apt_owner(self):
        from machines import provision
        directory = Path("fixture")
        for machine in ("linux", "debian", "linux-arm", "android"):
            with patch.object(provision.apt_downloads, "install") as owner:
                provision.libraries(Mock(), directory, machine)
            owner.assert_called_once_with(ANY, directory,
                                          provision.linux_qualification.TAURI_APT_PACKAGES)

    def test_delegated_ubuntu_archive_uses_official_primary_then_fallback(self):
        for prefix in ("mirror+file:/", "mirror+file:///"):
            original = ("Types: deb\nURIs: " + prefix + "etc/apt/apt-mirrors.txt\n"
                        "Suites: noble noble-updates noble-backports\nComponents: main universe\n"
                        "Signed-By: /keys/ubuntu.gpg\n")
            primary = policy.sources(original, delegated_archive=True)
            fallback = policy.sources(primary, True)
            for value, archive in ((primary, policy.ARCHIVES[0]),
                                   (fallback, policy.ARCHIVES[1])):
                self.assertEqual(value.splitlines()[1], "URIs: " + archive)
                self.assertEqual(value.splitlines()[2:], original.splitlines()[2:])
                self.assertNotIn("mirror+file:", value)
            self.assertEqual(policy.sources(fallback, True), fallback)

    def test_unrecognised_file_delegations_and_security_sources_are_untouched(self):
        values = ("mirror+file:/etc/apt/apt-mirrors-security.txt",
                  "mirror+file:/tmp/apt-mirrors.txt",
                  "mirror+file://etc/apt/apt-mirrors.txt",
                  "mirror+file:/etc/apt/apt-mirrors.txt.attacker.invalid",
                  "mirror+file:/etc/apt/apt-mirrors.txt/other",
                  "mirror+file:/etc/apt/../apt/apt-mirrors.txt",
                  "https://attacker.invalid/mirror+file:/etc/apt/apt-mirrors.txt")
        for value in values:
            with self.subTest(value=value):
                self.assertEqual(policy.sources("URIs: " + value + "\n", True, True),
                                 "URIs: " + value + "\n")

    def test_shared_configure_resolves_only_the_fixed_archive_list(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "sources.list.d").mkdir()
            classic, deb822 = root / "sources.list", root / "sources.list.d/ubuntu.sources"
            classic.write_text("deb mirror+file:/etc/apt/apt-mirrors.txt noble main\n")
            deb822.write_text("URIs: mirror+file:/etc/apt/apt-mirrors.txt\n"
                              "Suites: noble-updates\nSigned-By: /keys/ubuntu.gpg\n")
            (root / "apt-mirrors.txt").write_text(
                "# regional origin\n"
                "http://us-west-2.ec2.archive.ubuntu.com/ubuntu/\tpriority:1\n"
                "https://archive.ubuntu.com/ubuntu/\tpriority:2\n"
                "https://security.ubuntu.com/ubuntu/\tpriority:3\n")
            for fallback, archive in enumerate(policy.ARCHIVES):
                policy.configure(root, bool(fallback))
                self.assertIn("deb " + archive + " noble main", classic.read_text())
                self.assertIn("URIs: " + archive, deb822.read_text())
                self.assertIn("Signed-By: /keys/ubuntu.gpg", deb822.read_text())
                config = (root / "apt.conf.d/80-ci-downloads").read_text()
                self.assertEqual(config, policy.CONFIG)

    def test_delegated_ports_security_and_debian_origins_keep_their_route(self):
        for url in ("http://ports.ubuntu.com/ubuntu-ports",
                    "https://security.ubuntu.com/ubuntu",
                    "https://deb.debian.org/debian"):
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                source = root / "sources.list"
                original = "deb mirror+file:/etc/apt/apt-mirrors.txt stable main\n"
                source.write_text(original)
                (root / "apt-mirrors.txt").write_text(url + "\n")
                policy.configure(root, fallback=True)
                self.assertEqual(source.read_text(), original)

    def test_unofficial_ambiguous_empty_and_oversize_lists_refuse(self):
        regional = "https://us-west-2.ec2.archive.ubuntu.com/ubuntu"
        for value in ("", "# no origin\n", "https://attacker.invalid/ubuntu\n",
                      regional + "\nhttp://ports.ubuntu.com/ubuntu-ports\n",
                      "https://archive.ubuntu.com.attacker.invalid/ubuntu\n",
                      "x" * 65537, (regional + "\n") * 257):
            with self.subTest(value=value[:60]), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                (root / "sources.list").write_text(
                    "deb mirror+file:/etc/apt/apt-mirrors.txt noble main\n")
                (root / "apt-mirrors.txt").write_text(value)
                with self.assertRaises(ValueError):
                    policy.configure(root)

    def test_missing_list_refuses_and_unrecognised_reference_is_never_followed(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "sources.list"
            source.write_text("deb mirror+file:/etc/apt/apt-mirrors.txt noble main\n")
            with self.assertRaises(ValueError):
                policy.configure(root)
            source.write_text("deb mirror+file:/unrecognised/elsewhere noble main\n")
            policy.configure(root)
            self.assertIn("mirror+file:/unrecognised/elsewhere", source.read_text())

    def test_symlinked_fixed_list_refuses_without_following_it(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with patch.object(type(root), "is_symlink", return_value=True):
                with self.assertRaisesRegex(ValueError, "mirror-list-file"):
                    policy.archive_mirror_list(root)

    def test_workflow_apt_jobs_use_the_same_public_download_owner(self):
        workflows = Path(__file__).resolve().parents[3] / ".github/workflows"
        for name, count in (("desktop-tauri-smoke", 1), ("core-dependency-checks", 2),
                            ("devlane-encrypted", 2)):
            text = (workflows / (name + ".yml")).read_text()
            self.assertEqual(text.count("kit/ci/apt_downloads/install.py 1050"), count)
            self.assertNotIn("apt-get", text)

    def test_official_archives_only_and_preserve_signed_pockets(self):
        self.assertEqual(policy.ARCHIVES, ("https://azure.archive.ubuntu.com/ubuntu",
                                          "https://archive.ubuntu.com/ubuntu"))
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
