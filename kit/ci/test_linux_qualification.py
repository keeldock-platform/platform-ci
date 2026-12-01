import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import linux_qualification as subject


def environment():
    return {"GITHUB_REPOSITORY": "keeldock-platform/platform-ci", "RUNNER_OS": "Linux",
            "GITHUB_SHA": "a" * 40, "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "1"}


class CaptureStub:
    def __init__(self, fail_fetch=False, apt_seconds=0):
        self.environment, self.commands, self.fail_fetch = {}, [], fail_fetch
        self.apt_seconds = apt_seconds

    def run(self, argv, cwd, timeout=120):
        self.commands.append((argv, dict(self.environment)))
        if "libgtk-3-dev" in argv and float(argv[7]) < self.apt_seconds:
            raise TimeoutError("fixture mirror transfer exceeded command budget")
        if self.fail_fetch and "fetch" in argv:
            raise AssertionError("fixture download failed")
        if argv == ["node", "--version"]:
            return b"v24.22.1\n"
        if argv[-1] == "--version":
            return b"wasm-bindgen 0.2.130\n"
        return b""


class LinuxQualificationTests(unittest.TestCase):
    def test_slow_mirror_transfer_beyond_old_bound_completes_all_provisioning(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            control = root / "control"
            (control / "ci").mkdir(parents=True)
            (control / "ci/three-platform-node-lock.json").write_text("{}")
            subject.provision(CaptureStub(apt_seconds=700), root, control, environment())
            self.assertEqual(subject.require_provision(root, environment()),
                             subject.tool_paths(root))

    def test_apt_timeout_never_writes_a_provision_receipt(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            control = root / "control"
            (control / "ci").mkdir(parents=True)
            (control / "ci/three-platform-node-lock.json").write_text("{}")
            capture = CaptureStub(apt_seconds=subject.APT_INSTALL_TIMEOUT + 1)
            with self.assertRaises(TimeoutError):
                subject.provision(capture, root, control, environment())
            self.assertFalse((root / "linux-provision.receipt").exists())
            with self.assertRaises(AssertionError):
                subject.require_provision(root, environment())

    def test_receipt_binds_current_run_and_refuses_stale_or_malformed(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary)
            for path in subject.tool_paths(state).values():
                path.mkdir(parents=True, exist_ok=True)
            marker = state / "linux-provision.receipt"
            marker.write_bytes(subject.receipt(environment()))
            self.assertEqual(subject.require_provision(state, environment()), subject.tool_paths(state))
            for data in (b"malformed", subject.receipt(dict(environment(), GITHUB_RUN_ID="456"))):
                marker.write_bytes(data)
                with self.assertRaises(AssertionError):
                    subject.require_provision(state, environment())

    def test_provision_has_locked_tools_isolated_roots_and_no_source_authority(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            control = root / "control"
            (control / "ci").mkdir(parents=True)
            (control / "ci/three-platform-node-lock.json").write_text("{}")
            capture = CaptureStub()
            subject.provision(capture, root, control, environment())
            commands = [command for command, unused in capture.commands]
            install = next(command for command in commands if "wasm-bindgen-cli" in command)
            self.assertIn("--locked", install)
            self.assertIn("0.2.130", install)
            self.assertIn(["rustup", "target", "add", "wasm32-unknown-unknown", "--toolchain", "1.99.1"], commands)
            self.assertEqual(commands[-1][-5:], ["install", "--with-deps", "chromium", "firefox", "webkit"])
            apt = next(command for command in commands if "libgtk-3-dev" in command)
            self.assertEqual(apt[:4], ["sudo", "-n", "env", "DEBIAN_FRONTEND=noninteractive"])
            self.assertEqual(apt[6],
                             str(subject.apt_downloads.ROOT / "apt_downloads/install.py"))
            self.assertEqual(apt[8:], list(subject.TAURI_APT_PACKAGES))
            self.assertIn("libgtk-3-dev", apt)
            self.assertIn("libwebkit2gtk-4.1-dev", apt)
            self.assertLess(commands.index(apt), commands.index(install))
            self.assertTrue(any(command[:3] == ["pkg-config", "--exists", "glib-2.0"] for command in commands))
            self.assertEqual(capture.environment, {})
            for unused_command, env in capture.commands:
                self.assertNotIn("SOURCE_READ_01", env)
                self.assertNotIn("SOURCE_MAP", env)
                self.assertFalse(any("runtime/target" in value.replace("\\", "/")
                                     for value in env.values()))
            with self.assertRaises(AssertionError):
                subject.provision(capture, root, control, dict(environment(), SOURCE_READ_01="forbidden-fixture"))

    def test_fetch_all_locked_inputs_before_offline_and_preserve_failure(self):
        capture = CaptureStub()
        subject.fetch_source(capture, Path("fixture"))
        self.assertEqual(len(capture.commands), 3)
        self.assertEqual(capture.commands[-1][0][-2:], ["--target", "wasm32-unknown-unknown"])
        self.assertTrue(all("--locked" in command and "CARGO_NET_OFFLINE" not in env for command, env in capture.commands))
        self.assertEqual(capture.environment["CARGO_NET_OFFLINE"], "true")
        failed = CaptureStub(fail_fetch=True)
        with self.assertRaises(AssertionError):
            subject.fetch_source(failed, Path("fixture"))
        self.assertNotIn("CARGO_NET_OFFLINE", failed.environment)

    def test_private_cargo_is_separate_and_generated_output_is_removed(self):
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary)
            for path in subject.tool_paths(state).values():
                path.mkdir(parents=True, exist_ok=True)
            (state / "linux-provision.receipt").write_bytes(subject.receipt(environment()))
            capture = CaptureStub()
            subject.configure_source(capture, state, environment())
            self.assertNotEqual(capture.environment["CARGO_HOME"], str(subject.tool_paths(state)["cargo"]))
            output = state / "project/runtime/target/encrypted-workspace-qualification"
            output.mkdir(parents=True)
            (output / "stale").write_text("fixture")
            subject.reset_output(state / "project")
            self.assertFalse(output.exists())
            self.assertTrue(subject.tool_paths(state)["bindgen"].is_dir())


if __name__ == "__main__":
    unittest.main()
