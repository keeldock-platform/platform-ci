"""Route-owned device session: boot before the slot, export, switch by variant, tear down."""

import os
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from kit.ci.machines import mobile_driver
from kit.ci.unit_route import browsers, devices, devices_child, mobile_child

UDID = "A1B2C3D4-0000-4000-8000-0123456789AB"
SDK = dict(ANDROID_HOME="/sdk", JAVA_HOME_17_X64="/java", PATH="/usr/bin")


def session(platform, variants, output=b""):
    capture = Mock(environment={}, records=[])
    capture.run.return_value = output
    row = dict(platform=platform)
    return devices.Devices(capture, Path("/state"), row, variants), capture


class AndroidTests(unittest.TestCase):
    def setUp(self):
        self.environment = patch.dict(os.environ, SDK)
        self.environment.start()
        os.environ.pop("ANDROID_ADB_SERVER_PORT", None)
        self.addCleanup(self.environment.stop)
        patcher = patch.object(devices.process_ownership, "start")
        self.start = patcher.start()
        self.owned = self.start.return_value
        self.owned.process.poll.return_value = None
        self.emulators = lambda: [c for c in self.start.call_args_list if c.args[0][0] == "emulator"]
        self.addCleanup(patcher.stop)
        wait_ready = patch.object(devices, "_wait_adb_server")
        self.wait_adb = wait_ready.start()
        self.addCleanup(wait_ready.stop)
        wait_release = patch.object(devices, "_wait_adb_released")
        self.wait_release = wait_release.start()
        self.addCleanup(wait_release.stop)

    def test_prepare_creates_each_variant_image_once(self):
        android, capture = session("android-emulator", {"b0": "api36", "b1": "api35", "b2": "api36"})
        android.prepare()
        calls = [json_options(call) for call in capture.run.call_args_list]
        self.assertEqual([(c["action"], c["variant"]) for c in calls],
                         [("android-prepare", "api35"), ("android-prepare", "api36")])

    def test_activation_owns_emulator_and_exports_serial_and_tools(self):
        android, capture = session("android-emulator", {"b0": "api35"})
        android.activate("b0")
        self.assertEqual([c.args[0][:3] for c in self.start.call_args_list],
                         [["adb", "server", "nodaemon"], ["emulator", "-avd", "ci-api35"]])
        argv = self.start.call_args
        self.assertEqual(argv.args[0], mobile_child.emulator_argv("ci-api35"))
        self.assertEqual(argv.kwargs["stdout"], subprocess.DEVNULL)
        self.assertEqual(argv.kwargs["stderr"], subprocess.DEVNULL)
        self.assertEqual(argv.kwargs["cwd"], Path("/state"))
        self.assertTrue(argv.kwargs["env"]["PATH"].startswith("/java/bin:/sdk/platform-tools:"))
        self.assertEqual(json_options(capture.run.call_args)["action"], "android-ready")
        exported = capture.environment
        self.assertEqual(exported["ANDROID_SERIAL"], "emulator-5554")
        self.assertEqual(exported["ANDROID_HOME"], "/sdk")
        self.assertTrue(exported["PATH"].startswith("/sdk/platform-tools:"))

    def test_same_variant_keeps_device_and_other_variant_replaces_it(self):
        android, capture = session("android-emulator", {"b0": "api35", "b1": "api35", "b2": "api36"})
        android.activate("b0")
        android.activate("b1")
        self.assertEqual(len(self.emulators()), 1)
        android.activate("b2")
        self.assertEqual(len(self.emulators()), 2)
        self.assertEqual(self.owned.terminate.call_count, 2)
        self.assertEqual(self.actions_variants(capture), ["api35", "api36"])

    def actions_variants(self, capture):
        return [json_options(call)["variant"] for call in capture.run.call_args_list]

    def test_boot_failure_stops_emulator_clears_environment_and_raises(self):
        android, capture = session("android-emulator", {"b0": "api35"})
        capture.run.side_effect = AssertionError("boot")
        with self.assertRaises(AssertionError):
            android.activate("b0")
        self.assertEqual(self.owned.terminate.call_count, 2)
        self.assertEqual(self.owned.close.call_count, 2)
        self.assertEqual(capture.environment, {})

    def test_close_terminates_and_restores_path(self):
        android, capture = session("android-emulator", {"b0": "api35"})
        capture.environment["PATH"] = "/original"
        android.activate("b0")
        android.close()
        self.assertEqual(self.owned.terminate.call_count, 2)
        self.assertEqual(capture.environment, {"PATH": "/original"})
        android.close()
        self.assertEqual(self.owned.terminate.call_count, 2)

    def test_unknown_slot_uses_default_variant(self):
        android, capture = session("android-emulator", {})
        android.activate("missing")
        self.assertEqual(self.start.call_args.args[0],
                         mobile_child.emulator_argv("ci-api35"))

    def test_partial_teardown_still_stops_adb_when_emulator_terminate_raises(self):
        adb, emulator = Mock(), Mock()
        error = devices.process_ownership.OwnershipError("ownership-not-empty")
        emulator.terminate.side_effect = error
        self.start.side_effect = [adb, emulator]
        android, capture = session("android-emulator", {"b0": "api35"})
        android.activate("b0")
        with self.assertRaises(devices.process_ownership.OwnershipError) as raised:
            android.close()
        self.assertIs(raised.exception, error)
        emulator.terminate.assert_called_once()
        emulator.close.assert_called_once()
        adb.terminate.assert_called_once()
        adb.close.assert_called_once()
        self.wait_release.assert_called_once_with(5037)
        self.assertEqual(capture.environment, {"PATH": "/usr/bin"})


class AndroidAdbReadinessTests(unittest.TestCase):
    def setUp(self):
        self.environment = patch.dict(os.environ, SDK)
        self.environment.start()
        os.environ.pop("ANDROID_ADB_SERVER_PORT", None)
        self.addCleanup(self.environment.stop)

    def test_waits_for_adb_ready_before_starting_emulator_and_android_ready(self):
        events = []
        adb, emulator = Mock(), Mock()
        adb.process.poll.return_value = None
        probes = iter([OSError("refused"), OSError("refused"), None])

        def fake_start(argv, **kwargs):
            events.append("start:" + argv[0])
            return adb if argv[0] == "adb" else emulator

        def fake_connect(address, timeout=None):
            events.append(("probe", address))
            outcome = next(probes)
            if outcome is not None:
                raise outcome
            return Mock(__enter__=Mock(return_value=None), __exit__=Mock(return_value=False))

        android, capture = session("android-emulator", {"b0": "api35"})
        capture.run.side_effect = lambda *a, **kw: events.append("android-ready") or b""
        with patch.object(devices.process_ownership, "start", side_effect=fake_start), \
                patch.object(devices.socket, "create_connection", side_effect=fake_connect), \
                patch.object(devices.time, "sleep"):
            android.activate("b0")
        self.assertEqual(events, [
            "start:adb",
            ("probe", ("127.0.0.1", 5037)),
            ("probe", ("127.0.0.1", 5037)),
            ("probe", ("127.0.0.1", 5037)),
            "start:emulator",
            "android-ready",
        ])

    def test_adb_port_override_probes_real_loopback_listener(self):
        adb, emulator = Mock(), Mock()
        adb.process.poll.return_value = None
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
            server.bind(("127.0.0.1", 0))
            server.listen(1)
            port = server.getsockname()[1]
            with patch.dict(os.environ, {"ANDROID_ADB_SERVER_PORT": str(port)}), \
                    patch.object(devices.process_ownership, "start",
                                 side_effect=[adb, emulator]) as start:
                android, capture = session("android-emulator", {"b0": "api35"})
                android.activate("b0")
                self.assertEqual(start.call_args_list[0].kwargs["env"]["ANDROID_ADB_SERVER_PORT"],
                                 str(port))
                capture.run.assert_called_once()

    def test_adb_early_exit_fails_fast_and_tears_down_owned_processes(self):
        adb = Mock()
        adb.process.poll.return_value = 1
        android, capture = session("android-emulator", {"b0": "api35"})
        with patch.object(devices.process_ownership, "start", return_value=adb) as start, \
                patch.object(devices.socket, "create_connection", side_effect=OSError("refused")):
            with self.assertRaisesRegex(ValueError, "unit-device-adb-exited"):
                android.activate("b0")
        start.assert_called_once()
        capture.run.assert_not_called()
        adb.terminate.assert_called_once()
        adb.close.assert_called_once()
        self.assertEqual(capture.environment, {})

    def test_adb_timeout_raises_and_tears_down_owned_processes(self):
        adb = Mock()
        adb.process.poll.return_value = None
        android, capture = session("android-emulator", {"b0": "api35"})
        with patch.object(devices.process_ownership, "start", return_value=adb) as start, \
                patch.object(devices, "ADB_READY_TIMEOUT", 0.0), \
                patch.object(devices.socket, "create_connection", side_effect=OSError("refused")):
            with self.assertRaisesRegex(ValueError, "unit-device-adb-timeout"):
                android.activate("b0")
        start.assert_called_once()
        capture.run.assert_not_called()
        adb.terminate.assert_called_once()
        adb.close.assert_called_once()
        self.assertEqual(capture.environment, {})

    def test_deactivate_waits_for_adb_port_release(self):
        adb, emulator = Mock(), Mock()
        adb.process.poll.return_value = None
        probes = iter([
            Mock(__enter__=Mock(return_value=None), __exit__=Mock(return_value=False)),
            Mock(__enter__=Mock(return_value=None), __exit__=Mock(return_value=False)),
            OSError("refused"),
        ])

        def fake_connect(address, timeout=None):
            outcome = next(probes)
            if isinstance(outcome, BaseException):
                raise outcome
            return outcome

        android, _ = session("android-emulator", {"b0": "api35"})
        with patch.object(devices.process_ownership, "start", side_effect=[adb, emulator]), \
                patch.object(devices.socket, "create_connection",
                             side_effect=fake_connect) as connect, \
                patch.object(devices.time, "sleep"):
            android.activate("b0")
            android.deactivate()
        self.assertEqual(connect.call_count, 3)
        adb.terminate.assert_called_once()
        emulator.terminate.assert_called_once()


class IosAndOtherTests(unittest.TestCase):
    def test_boot_exports_validated_udid_and_close_shuts_it_down(self):
        ios, capture = session("ios-simulator", {"b0": "phone"},
                               b"Monitoring boot status...\n" + UDID.encode() + b"\n")
        ios.activate("b0")
        self.assertEqual(capture.environment["KD_CI_SIMULATOR_UDID"], UDID)
        ios.close()
        self.assertEqual(json_options(capture.run.call_args),
                         dict(action="ios-shutdown", machine="ios", sdk="", java=java(),
                              udid=UDID))
        self.assertEqual(capture.environment, {})

    def test_variant_switch_shuts_previous_simulator_before_booting_next(self):
        ios, capture = session("ios-simulator", {"b0": "phone", "b1": "tablet"},
                               UDID.encode())
        ios.activate("b0")
        ios.activate("b1")
        self.assertEqual([json_options(c)["action"] for c in capture.run.call_args_list],
                         ["ios-boot", "ios-shutdown", "ios-boot"])

    def test_untrusted_boot_output_is_refused(self):
        ios, capture = session("ios-simulator", {"b0": "phone"}, b"not-a-udid\n")
        with self.assertRaisesRegex(ValueError, "udid"):
            ios.activate("b0")
        self.assertEqual(capture.environment, {})

    def test_web_and_unrelated_platforms_never_start_devices(self):
        for platform in ("web-linux", "linux-debian", "windows-x64"):
            other, capture = session(platform, {"b0": "chromium"})
            other.prepare()
            other.activate("b0")
            other.close()
            capture.run.assert_not_called()

    def test_close_grants_teardown_reserve_when_deadline_expired(self):
        ios, capture = session("ios-simulator", {"b0": "phone"}, UDID.encode())
        ios.activate("b0")
        expired = time.monotonic() - 1
        capture.deadline = expired
        remaining = []

        def check_deadline(*args, **kwargs):
            timeout = min(kwargs["timeout"], capture.deadline - time.monotonic())
            assert timeout > 0
            remaining.append(timeout)
            return b""

        capture.run.side_effect = check_deadline
        ios.close()
        self.assertEqual(len(remaining), 1)
        self.assertGreater(remaining[0], 0)
        self.assertLessEqual(remaining[0], 120)
        self.assertEqual(capture.deadline, expired)

    def test_close_does_not_mask_sealing_when_ios_shutdown_fails(self):
        ios, capture = session("ios-simulator", {"b0": "phone"}, UDID.encode())
        ios.activate("b0")
        expired = time.monotonic() - 1
        capture.deadline = expired
        capture.run.side_effect = AssertionError("simctl shutdown failed")
        ios.close()
        self.assertEqual(json_options(capture.run.call_args)["action"], "ios-shutdown")
        self.assertEqual(capture.deadline, expired)
        self.assertEqual(capture.environment, {})


class ChildAndDriverTests(unittest.TestCase):
    def test_android_ready_refuses_wrong_api_level_or_missing_arm64_translation(self):
        env = dict(PATH="/usr/bin", ANDROID_NDK_HOME="/ndk")
        with patch.object(devices_child.mobile_child, "android_environment"), \
                patch.object(devices_child.mobile_child, "wait_boot"), \
                patch.object(devices_child.devices, "command") as command:
            command.side_effect = [b"34\n"]
            with self.assertRaisesRegex(ValueError, "api"):
                devices_child.android_ready(Path("."), env, "api35")
            command.side_effect = [b"35\n", b"x86_64,x86\n"]
            with self.assertRaisesRegex(ValueError, "abi"):
                devices_child.android_ready(Path("."), env, "api35")
            command.side_effect = [b"35\n", b"x86_64,arm64-v8a\n"]
            devices_child.android_ready(Path("."), env, "api35")

    def test_driver_variants_select_pinned_image_avd_and_device_family(self):
        self.assertEqual(mobile_driver.android_api(None), "35")
        self.assertEqual(mobile_driver.android_api("api36"), "36")
        self.assertEqual(mobile_driver.android_required_abis("api35"), ("x86_64", "arm64-v8a"))
        for bad in ("api29", "api36; rm", "api99"):
            with self.assertRaisesRegex(ValueError, "variant"):
                mobile_driver.android_api(bad)
        with tempfile.TemporaryDirectory() as temporary:
            sdk = Path(temporary)
            for variant in ("api35", "api36"):
                pin = mobile_driver.android_image_pin(variant)
                props = sdk.joinpath(*pin["package"].split(";")) / "source.properties"
                props.parent.mkdir(parents=True)
                props.write_text(
                    f"Pkg.Revision={pin['revision']}\n"
                    f"AndroidVersion.ApiLevel={pin['api']}\n"
                    f"SystemImage.TagId={pin['tag']}\n"
                    f"SystemImage.Abi={pin['abi']}\n",
                    encoding="utf-8",
                )
            env = dict(ANDROID_HOME=str(sdk))
            with patch.object(mobile_driver, "command") as command, \
                    patch.object(mobile_driver, "android_acceleration"):
                mobile_driver.prepare_device(Path("."), env, "android", "api36")
                self.assertEqual(env["MOBILE_ANDROID_AVD"], "ci-api36")
                self.assertIn("system-images;android-36;google_apis;x86_64",
                              command.call_args_list[0].args[0])
                mobile_driver.prepare_device(Path("."), env, "android")
                self.assertEqual(env["MOBILE_ANDROID_AVD"], "ci")
            bad_props = sdk / "system-images/android-35/google_apis/x86_64/source.properties"
            bad_props.write_text(
                "Pkg.Revision=999\nAndroidVersion.ApiLevel=35\n"
                "SystemImage.TagId=google_apis\nSystemImage.Abi=x86_64\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "image-pin"):
                mobile_driver.verify_android_image(sdk, mobile_driver.android_image_pin("api35"))
            bad_props.unlink()
            with self.assertRaisesRegex(ValueError, "image-pin"):
                mobile_driver.verify_android_image(sdk, mobile_driver.android_image_pin("api35"))

    def test_ios_variant_picks_matching_family(self):
        listing = b'{"devices":{"iOS 18":[{"udid":"P","name":"iPhone 16","isAvailable":true,' \
                  b'"state":"Shutdown"},{"udid":"T","name":"iPad Pro","isAvailable":true,' \
                  b'"state":"Shutdown"}]}}'
        cases = (("phone", "P"), ("iphone", "P"), ("tablet", "T"), ("ipad", "T"), (None, "P"))
        for variant, expected in cases:
            env = {}
            with patch.object(mobile_driver, "command", return_value=listing):
                mobile_driver.prepare_device(Path("."), env, "ios", variant)
            self.assertEqual(env["MOBILE_IOS_UDID"], expected)

    def test_ios_variant_refuses_unknown_values(self):
        for bad in ("watch", "unknown", "", "iPhone", "tablet; rm"):
            with patch.object(mobile_driver, "command") as command:
                with self.assertRaisesRegex(ValueError, "unit-device-variant"):
                    mobile_driver.prepare_device(Path("."), {}, "ios", bad)
                command.assert_not_called()

    def test_ios_boot_waits_for_simctl_getenv_before_printing_udid(self):
        calls = []

        def fake_prepare(cwd, env, machine, variant):
            env["MOBILE_IOS_UDID"] = UDID

        def fake_command(argv, cwd, env, timeout=None):
            calls.append((argv, timeout))
            return b"iPhone16,1\n"

        with patch.object(devices_child.devices, "prepare_device", side_effect=fake_prepare), \
                patch.object(devices_child.devices, "command", side_effect=fake_command), \
                patch.object(devices_child.sys, "stdout", Mock()) as stdout:
            devices_child.ios_boot(Path("/state"), {}, "phone")
        self.assertEqual([argv for argv, _ in calls], [
            ["xcrun", "simctl", "boot", UDID],
            ["xcrun", "simctl", "bootstatus", UDID, "-b"],
            ["xcrun", "simctl", "getenv", UDID, "SIMULATOR_MODEL_IDENTIFIER"],
        ])
        self.assertEqual(calls[2][1], 120)
        stdout.write.assert_called_once_with("\n" + UDID + "\n")


class LifecycleTests(unittest.TestCase):
    def lifecycle(self, device):
        from kit.ci.unit_route.lifecycle import Lifecycle, Stages
        life = Lifecycle(Mock(), Mock(), Path("/state"), Path("/project"), Mock(), Mock(),
                         lambda profiles: None)
        life.attach(Stages(), Mock(), Mock(), device)
        return life

    def test_slot_activates_and_close_authority_tears_down_before_lease_close(self):
        order = []
        device = Mock()
        device.activate.side_effect = lambda slot: order.append("activate:" + slot)
        device.close.side_effect = lambda: order.append("device-close")
        life = self.lifecycle(device)
        life.lease.close.side_effect = lambda: order.append("lease-close")
        life.slot("b00000")
        with self.assertRaises(ValueError):  # project still exists in this stub; order is what matters
            life.close_authority()
        self.assertEqual(order, ["activate:b00000", "device-close", "lease-close"])

    def test_lease_still_closes_when_device_teardown_fails(self):
        device = Mock()
        device.close.side_effect = AssertionError("stop")
        life = self.lifecycle(device)
        with self.assertRaises(AssertionError):
            life.close_authority()
        life.lease.close.assert_called_once()

    def test_no_devices_is_a_noop(self):
        life = self.lifecycle(None)
        life.slot("b00000")


class BrowserTests(unittest.TestCase):
    def test_only_web_linux_installs_pinned_browsers_and_exports_path(self):
        capture = Mock(environment={})
        with tempfile.TemporaryDirectory() as temporary, \
                patch.object(browsers.linux_qualification, "install_browsers") as install:
            state = Path(temporary)
            browsers.install(capture, state, dict(platform="android-emulator"))
            install.assert_not_called()
            browsers.install(capture, state, dict(platform="web-linux"))
            install.assert_called_once()
            self.assertEqual(capture.environment["PLAYWRIGHT_BROWSERS_PATH"],
                             str(state / "public-tools/playwright-1.65.1"))
            self.assertEqual(install.call_args.args[2], browsers.ROOT)

    def test_only_web_linux_installs_verified_wasm_bindgen_and_prepends_path(self):
        import io, tarfile
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            info = tarfile.TarInfo("wasm-bindgen-0.2.130/wasm-bindgen")
            payload = b"#!/bin/sh\necho wasm-bindgen 0.2.130\n"
            info.size = len(payload)
            tf.addfile(info, io.BytesIO(payload))
        archive = buf.getvalue()
        capture = Mock(environment={"PATH": "/usr/bin"})
        capture.run.return_value = b"wasm-bindgen 0.2.130\n"
        with tempfile.TemporaryDirectory() as temporary, \
                patch.object(browsers.shared_tools, "download", return_value=archive) as dl:
            state = Path(temporary)
            browsers.install_wasm_bindgen(capture, state, dict(platform="android-emulator"))
            dl.assert_not_called()
            browsers.install_wasm_bindgen(capture, state, dict(platform="web-linux"))
            dl.assert_called_once_with(browsers.WASM_BINDGEN_URL, browsers.WASM_BINDGEN_SHA256)
            bin_dir = state / "public-tools/wasm-bindgen-0.2.130/bin"
            self.assertTrue((bin_dir / "wasm-bindgen").is_file())
            self.assertTrue(capture.environment["PATH"].startswith(str(bin_dir) + os.pathsep))


def java():
    return os.environ.get("JAVA_HOME_17_X64", os.environ.get("JAVA_HOME", ""))


def json_options(call):
    import json
    return json.loads(call.args[0][-1])


if __name__ == "__main__":
    unittest.main()
