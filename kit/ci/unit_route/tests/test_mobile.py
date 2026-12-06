"""Mobile glue preserves command failures and refuses local installation/foreign targets."""

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from kit.ci.unit_route import mobile, mobile_child


class MobileTests(unittest.TestCase):
    def test_install_refuses_local_and_non_mobile_does_nothing(self):
        capture = Mock()
        with patch.dict("os.environ", {}, clear=True):
            mobile.install(capture, Path("/absent"), "linux")
            with self.assertRaisesRegex(ValueError, "hosted-only"):
                mobile.install(capture, Path("/absent"), "ios")
        capture.run.assert_not_called()

    def test_wrapper_preserves_android_x64_and_arm64_and_rejects_foreign_targets(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            capture = Mock(directory=root, records=[], environment={})
            wrapped = mobile.Capture(capture, root, "android")
            for index, target in enumerate(("x86_64-linux-android", "aarch64-linux-android")):
                argv = ["cargo", "nextest", "run", "--target", target]
                wrapped.run(argv, root, timeout=4)
                record = json.loads((root / f"mobile-{index}.json").read_bytes())
                self.assertEqual(record["argv"], argv)
                self.assertEqual(capture.run.call_args.kwargs, dict(timeout=4))
                capture.records.append(record)
            for foreign in ("armv7-linux-androideabi", "aarch64-apple-ios-sim",
                            "x86_64-unknown-linux-gnu"):
                with self.assertRaisesRegex(ValueError, "target"):
                    wrapped.run(["cargo", "nextest", "run", "--target", foreign], root)

    def test_runner_keeps_failed_exit_and_shuts_down_simulator(self):
        with tempfile.TemporaryDirectory() as temporary:
            tool = Path(temporary) / "cargo-dinghy"
            tool.touch()
            argv = ["cargo", "test", "--doc", "--target", "aarch64-apple-ios-sim"]
            env = dict(PATH="/usr/bin", MOBILE_IOS_UDID="test-udid")
            with patch.object(mobile_child.devices, "environment", return_value=env), \
                    patch.object(mobile_child.devices, "prepare_device"), \
                    patch.object(mobile_child.devices, "command") as command, \
                    patch.object(mobile_child.subprocess, "run",
                                 return_value=SimpleNamespace(returncode=7)) as run:
                result = mobile_child.run(dict(machine="ios", tool=str(tool), argv=argv))
            self.assertEqual(result, 7)
            self.assertEqual(run.call_args.args[0], argv)
            key = "CARGO_TARGET_AARCH64_APPLE_IOS_SIM_RUNNER"
            self.assertEqual(run.call_args.kwargs["env"][key],
                             mobile_child.dinghy_runner(tool, "aarch64-apple-ios-sim", "test-udid"))
            self.assertEqual(command.call_args.args[0],
                             ["xcrun", "simctl", "shutdown", "test-udid"])

    def test_wrapper_hands_the_job_device_to_the_child_and_child_never_boots_another(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            serial = dict(ANDROID_SERIAL="emulator-5554")
            capture = Mock(directory=root, records=[], environment=serial)
            argv = ["cargo", "test", "--target", "x86_64-linux-android"]
            mobile.Capture(capture, root, "android").run(argv, root)
            self.assertEqual(json.loads((root / "mobile-0.json").read_bytes())["device"],
                             "emulator-5554")
            tool = root / "cargo-dinghy"
            tool.touch()
            env = dict(PATH="/usr/bin", ANDROID_NDK_HOME=str(root))
            with patch.object(mobile_child.devices, "environment", return_value=env), \
                    patch.object(mobile_child, "android_environment") as prepared, \
                    patch.object(mobile_child.devices, "prepare_device") as prepare, \
                    patch.object(mobile_child, "android_device") as boot, \
                    patch.object(mobile_child, "stop") as stop, \
                    patch.object(mobile_child.subprocess, "run",
                                 return_value=SimpleNamespace(returncode=3)) as run:
                code = mobile_child.run(dict(machine="android", tool=str(tool), argv=argv,
                                             device="emulator-5554"))
            self.assertEqual(code, 3)
            prepare.assert_not_called()
            boot.assert_not_called()
            stop.assert_not_called()
            prepared.assert_called_once()
            self.assertEqual(
                run.call_args.kwargs["env"]["CARGO_TARGET_X86_64_LINUX_ANDROID_RUNNER"],
                mobile_child.dinghy_runner(tool, "x86_64-linux-android", "emulator-5554"),
            )
            self.assertIn("--platform auto-android-x86_64",
                          run.call_args.kwargs["env"]["CARGO_TARGET_X86_64_LINUX_ANDROID_RUNNER"])

    def test_shared_ios_device_is_not_shut_down_by_a_command(self):
        with tempfile.TemporaryDirectory() as temporary:
            tool = Path(temporary) / "cargo-dinghy"
            tool.touch()
            argv = ["cargo", "test", "--target", "aarch64-apple-ios-sim"]
            with patch.object(mobile_child.devices, "environment", return_value=dict(PATH="/")), \
                    patch.object(mobile_child.devices, "command") as command, \
                    patch.object(mobile_child.devices, "prepare_device") as prepare, \
                    patch.object(mobile_child.subprocess, "run",
                                 return_value=SimpleNamespace(returncode=0)):
                self.assertEqual(mobile_child.run(dict(machine="ios", tool=str(tool),
                                                       argv=argv, device="UDID")), 0)
            command.assert_not_called()
            prepare.assert_not_called()

    def test_arm64_android_sets_ndk_linker_and_arm64_dinghy_runner(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            tools = root / "ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
            tools.mkdir(parents=True)
            tool = root / "cargo-dinghy"
            tool.touch()
            argv = ["cargo", "nextest", "run", "--target", "aarch64-linux-android"]
            env = dict(PATH="/usr/bin", ANDROID_NDK_HOME=str(root / "ndk"))
            with patch.object(mobile_child.devices, "environment", return_value=env), \
                    patch.object(mobile_child.subprocess, "run",
                                 return_value=SimpleNamespace(returncode=0)) as run:
                code = mobile_child.run(dict(machine="android", tool=str(tool), argv=argv,
                                             device="emulator-5554"))
            self.assertEqual(code, 0)
            child_env = run.call_args.kwargs["env"]
            self.assertEqual(
                child_env["CARGO_TARGET_AARCH64_LINUX_ANDROID_RUNNER"],
                mobile_child.dinghy_runner(tool, "aarch64-linux-android", "emulator-5554"),
            )
            self.assertIn("--platform auto-android-aarch64",
                          child_env["CARGO_TARGET_AARCH64_LINUX_ANDROID_RUNNER"])
            self.assertEqual(child_env["CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER"],
                             str(tools / "aarch64-linux-android35-clang"))
            self.assertEqual(child_env["CC_aarch64_linux_android"],
                             str(tools / "aarch64-linux-android35-clang"))
            self.assertEqual(child_env["AR_aarch64_linux_android"], str(tools / "llvm-ar"))
            self.assertEqual(child_env["CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER"],
                             str(tools / "x86_64-linux-android35-clang"))
            with self.assertRaisesRegex(ValueError, "target"):
                mobile_child.run(dict(machine="android", tool=str(tool),
                                      argv=["cargo", "test", "--target", "armv7-linux-androideabi"],
                                      device="emulator-5554"))

    def test_run_locked_only_runs_cargo_dinghy_under_lock(self):
        import io
        with tempfile.TemporaryDirectory() as temporary:
            lock = Path(temporary) / "dinghy.lock"
            with self.assertRaisesRegex(ValueError, "runner"):
                mobile_child.run_locked(str(lock), ["echo", "nope"])
            fake_out = io.BytesIO(
                b"tests::ok: test\nFORWARD_RESULT_TO_DINGHY_BECAUSE_ADB_DOES_NOT=0\n"
            )
            fake_proc = Mock(stdout=fake_out)
            fake_proc.wait.return_value = 5
            captured = io.BytesIO()
            fake_stdout = SimpleNamespace(buffer=captured)
            with patch.object(mobile_child.subprocess, "Popen", return_value=fake_proc) as popen, \
                    patch.object(mobile_child.sys, "stdout", fake_stdout):
                code = mobile_child.run_locked(str(lock), ["cargo", "dinghy", "-d", "dev", "runner"])
            self.assertEqual(code, 5)
            self.assertEqual(popen.call_args.args[0], ["cargo", "dinghy", "-d", "dev", "runner"])
            self.assertEqual(captured.getvalue(), b"tests::ok: test\n")

            list_out = io.BytesIO(b"\ntests::a: test\r\n\r\n")
            list_proc = Mock(stdout=list_out)
            list_proc.wait.return_value = 0
            list_captured = io.BytesIO()
            with patch.object(mobile_child.subprocess, "Popen", return_value=list_proc), \
                    patch.object(mobile_child.sys, "stdout", SimpleNamespace(buffer=list_captured)):
                code = mobile_child.run_locked(
                    str(lock),
                    ["cargo", "dinghy", "-d", "udid", "runner", "--", "/bin/t", "--list",
                     "--format", "terse"],
                )
            self.assertEqual(code, 0)
            self.assertEqual(list_captured.getvalue(), b"tests::a: test\r\n")

    def test_ios_sim_runner_uses_simctl_spawn_with_absolute_binary(self):
        with tempfile.TemporaryDirectory() as temporary:
            binary = Path(temporary) / "test-bin"
            binary.touch()
            runner = mobile_child.dinghy_runner(Path(temporary) / "cargo-dinghy",
                                                "aarch64-apple-ios-sim", "test-udid")
            self.assertIn("--ios-sim test-udid --", runner)
            with self.assertRaisesRegex(ValueError, "runner"):
                mobile_child.run_ios_sim("", [str(binary)])
            with self.assertRaisesRegex(ValueError, "runner"):
                mobile_child.run_ios_sim("test-udid", [])
            with patch.object(mobile_child.subprocess, "run",
                              return_value=SimpleNamespace(returncode=101)) as run:
                code = mobile_child.run_ios_sim("test-udid", [str(binary), "--list"])
            self.assertEqual(code, 101)
            self.assertEqual(
                run.call_args.args[0],
                ["xcrun", "simctl", "spawn", "test-udid", str(binary.resolve()), "--list"],
            )

    def test_ios_environment_sets_http1_and_disables_git_maintenance(self):
        env = {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "a.b", "GIT_CONFIG_VALUE_0": "1"}
        mobile_child.ios_environment(env)
        self.assertEqual(env["GIT_CONFIG_COUNT"], "4")
        pairs = {env[f"GIT_CONFIG_KEY_{i}"]: env[f"GIT_CONFIG_VALUE_{i}"] for i in range(4)}
        self.assertEqual(pairs["a.b"], "1")
        self.assertEqual(pairs["http.version"], "HTTP/1.1")
        self.assertEqual(pairs["maintenance.auto"], "false")
        self.assertEqual(pairs["gc.auto"], "0")
