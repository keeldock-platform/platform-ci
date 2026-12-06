"""Opt-in machine boundaries, defaults, private selection and execution wiring."""

import ast
import hashlib
import json
import os
from pathlib import Path
import tempfile
import subprocess
import sys
import unittest
from unittest.mock import Mock, patch

from diagnostic import audit, selection
from machines import catalog, execution, fixture, mobile_driver, provision
import three_platform as wrapper
import test_diagnostic as diagnostic_tests


class MachineTests(unittest.TestCase):
    def test_android_installs_emulator_before_checking_acceleration_and_source_execution(self):
        env = {"ANDROID_HOME": "/sdk"}
        options = dict(app="fixture", machine="android", synthetic=False)
        with patch.object(mobile_driver, "environment", return_value=env), \
                patch.object(mobile_driver, "verify_android_image") as verify, \
                patch.object(mobile_driver, "command") as command:
            mobile_driver.main(options)
        verify.assert_called_once_with("/sdk", mobile_driver.android_image_pin("api35"))
        commands = [call.args[0] for call in command.call_args_list]
        self.assertEqual([Path(argv[0]).name for argv in commands],
                         ["sdkmanager", "stat", "sudo", "sudo", "sudo", "sudo", "stat",
                          "emulator", "avdmanager", "bash"])
        self.assertEqual(commands[0][1], "emulator")
        self.assertEqual(commands[1:8], [
            ["stat", "-c", "%a:%u:%g", "/dev/kvm"],
            ["sudo", "-n", "udevadm", "control", "--reload-rules"],
            ["sudo", "-n", "udevadm", "trigger", "--name-match=kvm"],
            ["sudo", "-n", "udevadm", "settle"],
            ["sudo", "-n", "chmod", "a+rw", "/dev/kvm"],
            ["stat", "-c", "%a:%u:%g", "/dev/kvm"],
            ["emulator", "-accel-check"]])
        self.assertEqual(env["MOBILE_ANDROID_AVD"], "ci")

    def test_android_acceleration_failure_blocks_source_and_synthetic_execution(self):
        options = dict(app="fixture", machine="android", sdk="sdk", java="java")
        environment = {"ANDROID_HOME": "/sdk"}

        def failed_probe(argv, *args, **kwargs):
            if argv == ["emulator", "-accel-check"]:
                raise subprocess.CalledProcessError(11, "emulator")
            return b"666:0:993\n"

        for synthetic in (False, True):
            with self.subTest(synthetic=synthetic), \
                    patch.object(mobile_driver, "environment", return_value=environment), \
                    patch.object(mobile_driver, "verify_android_image"), \
                    patch.object(mobile_driver, "command") as command, \
                    patch.object(mobile_driver, "tauri") as tauri:
                command.side_effect = failed_probe
                with self.assertRaises(subprocess.CalledProcessError):
                    mobile_driver.main(dict(options, synthetic=synthetic))
                commands = [call.args[0] for call in command.call_args_list]
                self.assertEqual([Path(argv[0]).name for argv in commands],
                                 ["sdkmanager", "stat", "sudo", "sudo", "sudo", "sudo",
                                  "stat", "emulator"])
                self.assertEqual(commands[-1], ["emulator", "-accel-check"])
                tauri.assert_not_called()

    def test_android_image_pins_require_api30_plus_google_apis_x86_64_with_arm64_translation(self):
        pins = mobile_driver.ANDROID_IMAGE_PINS
        self.assertIn("api35", pins)
        for key, pin in pins.items():
            self.assertEqual(key, "api" + pin["api"])
            self.assertGreaterEqual(int(pin["api"]), 30)
            self.assertEqual(pin["tag"], "google_apis")
            self.assertEqual(pin["abi"], "x86_64")
            self.assertIn("arm64-v8a", pin["translated_abis"])
            self.assertEqual(
                pin["package"], f"system-images;android-{pin['api']};google_apis;x86_64"
            )
            self.assertTrue(pin["revision"].isdigit())
            self.assertEqual(len(pin["sha1"]), 40)

    def test_android_provision_installs_both_x86_64_and_aarch64_rust_targets(self):
        capture = Mock()
        capture.run.side_effect = [b"", b"cargo 1.99.1\n", b"v24.22.1\n", b""]
        with patch.object(provision, "libraries"), \
                patch.object(provision.shutil, "which", return_value="/usr/bin/rustup"):
            provision.prepare(capture, Path("state"), "android")
        self.assertEqual(
            capture.run.call_args_list[-1].args[0],
            ["rustup", "target", "add", "x86_64-linux-android", "aarch64-linux-android",
             "--toolchain", "1.99.1"],
        )

    def test_linux_venues_provision_install_wasm32_and_perl_for_vendored_openssl(self):
        self.assertIn("perl-core", provision.PACKAGES["fedora"])
        self.assertIn("perl", provision.PACKAGES["opensuse"])
        for machine in ("linux", "linux-arm", "debian", "fedora", "opensuse", "arch"):
            capture = Mock()
            capture.run.side_effect = [b"", b"cargo 1.99.1\n", b"v24.22.1\n", b""]
            with patch.object(provision, "libraries"), \
                    patch.object(provision.shutil, "which", return_value="/usr/bin/rustup"):
                provision.prepare(capture, Path("state"), machine)
            self.assertEqual(
                capture.run.call_args_list[-1].args[0],
                ["rustup", "target", "add", "wasm32-unknown-unknown", "--toolchain", "1.99.1"],
            )

    def test_windows_venues_prefer_strawberry_perl_for_vendored_openssl(self):
        for machine in ("windows", "windows-arm"):
            capture = Mock()
            capture.environment = {"PATH": r"C:\Program Files\Git\usr\bin"}
            capture.run.side_effect = [b"", b"", b"cargo 1.99.1\n", b"v24.22.1\n"]
            with patch.object(provision, "libraries"), \
                    patch.object(provision.Path, "is_file", return_value=True), \
                    patch.object(provision.Path, "is_dir", return_value=True), \
                    patch.object(provision.shutil, "which", return_value="rustup"):
                provision.prepare(capture, Path("state"), machine)
            self.assertTrue(capture.environment["PATH"].startswith(r"C:\Strawberry\perl\bin"))
            perl_argv = capture.run.call_args_list[0].args[0]
            self.assertTrue(perl_argv[0].endswith("perl.exe"))
            self.assertEqual(perl_argv[1:], ["-MLocale::Maketext::Simple", "-e", "1"])

    def test_failed_udev_reapply_blocks_the_emulator_probe(self):
        def denied(argv, *args, **kwargs):
            if "trigger" in argv:
                raise subprocess.CalledProcessError(1, "udevadm")
            return b"660:0:993\n"

        with patch.object(mobile_driver, "command", side_effect=denied) as command:
            with self.assertRaises(subprocess.CalledProcessError):
                mobile_driver.android_acceleration(Path("fixture"), {})
        commands = [call.args[0] for call in command.call_args_list]
        self.assertEqual(commands[-1], ["sudo", "-n", "udevadm", "trigger", "--name-match=kvm"])
        self.assertNotIn(["emulator", "-accel-check"], commands)

    def test_synthetic_android_uses_the_same_checked_device_preparation_before_build(self):
        app = Path("fixture")
        env = {"ANDROID_HOME": "/sdk"}
        with patch.object(mobile_driver, "prepare_device") as prepare, \
                patch.object(mobile_driver, "command"), \
                patch.object(mobile_driver, "tauri") as tauri:
            def build(*args):
                prepare.assert_called_once_with(app, env, "android")
                raise RuntimeError("build-started")
            tauri.side_effect = build
            with self.assertRaisesRegex(RuntimeError, "build-started"):
                mobile_driver.android(app, env)

    def test_generated_windows_icon_is_a_small_synthetic_resource(self):
        with tempfile.TemporaryDirectory() as temporary:
            app = Path(temporary)
            fixture.windows_icon(app)
            payload = (app / "src-tauri/icons/icon.ico").read_bytes()
            self.assertEqual(payload[:6], b"\x00\x00\x01\x00\x01\x00")
            self.assertEqual(payload[6:8], bytes((16, 16)))
            self.assertLess(len(payload), 2048)

    def test_android_identity_comes_from_apk_metadata(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            tool = root / "build-tools/35.0.0/aapt"
            tool.parent.mkdir(parents=True)
            tool.touch()
            badging = (b"package: name='org.fixture.desktop_tauri_smoke' versionCode='1'\n"
                       b"launchable-activity: name='org.fixture.MainActivity' label=''\n")
            with patch.object(mobile_driver, "command", return_value=badging) as command:
                package, activity = mobile_driver.android_identity(
                    root / "fixture.apk", root, {"ANDROID_HOME": str(root)})
            self.assertEqual(package, "org.fixture.desktop_tauri_smoke")
            self.assertEqual(activity, "org.fixture.MainActivity")
            self.assertEqual(command.call_args.args[0][1:3], ["dump", "badging"])
            with patch.object(mobile_driver, "command", return_value=b"malformed"):
                with self.assertRaises(AssertionError):
                    mobile_driver.android_identity(root / "fixture.apk", root,
                                                   {"ANDROID_HOME": str(root)})

    def test_every_machine_with_and_without_target_ids(self):
        for machine, runner in catalog.EXTRA.items():
            for targets in ("", "t01,t07"):
                with self.subTest(machine=machine, targets=targets):
                    result = selection.parse(machine, targets)
                    self.assertEqual(result["scope"], "diagnostic")
                    self.assertEqual(result["target_ids"], targets.split(",") if targets else [])
                    row = selection.matrix(result)["include"][0]
                    source, synthetic = catalog.TIMEOUTS[machine]
                    self.assertEqual(row, dict(machine=machine, runner=runner,
                                               container=catalog.container(machine),
                                               source_timeout=source,
                                               synthetic_timeout=synthetic))
                    self.assertEqual(catalog.selected(result, {"VALIDATION_MACHINE": machine}),
                                     machine)
                    with self.assertRaises(ValueError):
                        audit.require_full_manifest({"binding": dict(result, mode="source")})

    def test_distribution_containers_have_a_reaper_and_consistent_root_environment(self):
        for machine in catalog.CONTAINERS:
            container = catalog.container(machine)
            self.assertEqual(container["options"], "--init")
            self.assertEqual(container["env"]["HOME"], "/root")
            self.assertIn("/usr/bin", container["env"]["PATH"].split(":"))

    def test_strict_refusals_and_all_includes_every_machine(self):
        self.assertEqual(selection.parse()["platforms"], list(catalog.FULL))
        self.assertEqual(len(catalog.FULL), 12)
        for value in ("all,arch", "arch,arch", "Arch", "arch ", "arch;id", "ios\n",
                      "android,$(id)", "fedora:latest", "linux-arm,", "x" * 161):
            with self.subTest(value=value), self.assertRaises(ValueError):
                selection.parse(value)
        for machine in catalog.EXTRA:
            with self.assertRaises(ValueError):
                catalog.selected(selection.parse(machine), {})
            with self.assertRaises(ValueError):
                catalog.selected(selection.parse("linux"), {"VALIDATION_MACHINE": machine})
            # Every job of the default run names its machine; an unnamed job refuses.
            with self.assertRaises(ValueError):
                catalog.selected(selection.parse(), {})
            self.assertEqual(catalog.selected(selection.parse(),
                                              {"VALIDATION_MACHINE": machine}), machine)
        for machine in catalog.DEFAULTS:
            self.assertEqual(catalog.selected(selection.parse(),
                                              {"VALIDATION_MACHINE": machine}), "")

    def test_synthetic_selection_reads_event_and_refuses_private_targets(self):
        with tempfile.TemporaryDirectory() as temporary:
            event = Path(temporary) / "event.json"
            env = dict(GITHUB_EVENT_PATH=str(event), GITHUB_EVENT_NAME="workflow_dispatch")
            for machine in catalog.EXTRA:
                event.write_text(json.dumps({"inputs": {"platforms": machine}}))
                self.assertEqual(selection.from_environment(env)["platforms"], [machine])
                event.write_text(json.dumps({"inputs": {"platforms": machine, "tests": "t01"}}))
                with self.assertRaisesRegex(ValueError, "diagnostic-source-only"):
                    selection.from_environment(env)

    def test_real_selection_entry_point_from_repository_root(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            event = root / "event.json"
            event.write_text(json.dumps({"inputs": {"platforms": "arch"}}))
            env = dict(os.environ, GITHUB_EVENT_PATH=str(event),
                       GITHUB_EVENT_NAME="workflow_dispatch", VALIDATION_MODE="synthetic",
                       GITHUB_OUTPUT=str(root / "output"), GITHUB_STEP_SUMMARY=str(root / "summary"))
            result = subprocess.run([sys.executable, "-B", "kit/ci/diagnostic/selection.py"],
                                    cwd=wrapper.ROOT, env=env, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("arch=true\n", (root / "output").read_text())
            self.assertIn("native=false\n", (root / "output").read_text())

    def test_failed_prerequisites_never_execute_machine_source(self):
        context = dict(machine="ios", stage=Mock())
        with patch.object(execution, "run") as run:
            for failed in ("helpers", "trusted-wrapper", "acquisition", "toolchains"):
                states = dict.fromkeys(("helpers", "trusted-wrapper", "acquisition",
                                        "toolchains"), "PASS")
                states[failed] = "FAIL"
                execution.guarded(Mock(), Path("source"), selection.parse("ios"), states, context)
            run.assert_not_called()

    def test_every_native_machine_resolves_private_ids_inside_capture(self):
        for machine in catalog.EXTRA:
            helper = diagnostic_tests.SourceExecutionTests()
            with tempfile.TemporaryDirectory() as temporary, self.subTest(machine=machine):
                options = dict(environment={"VALIDATION_MACHINE": machine})

                def mobile(capture, project, selected, stage, context):
                    stage("mobile-" + selected + "-ci-script-required", lambda: None)
                    stage("mobile-" + selected + "-build-launch-smoke", lambda: None)

                with patch.object(provision, "prepare"), patch.object(execution, "mobile", mobile), \
                        patch.object(execution, "desktop_smoke"):
                    status, calls, binding = helper.execute_source(
                        Path(temporary), "t01", machine, options)
                self.assertEqual(status, 0, helper.public)
                self.assertEqual(binding["scope"], "diagnostic")
                self.assertEqual(binding["target_ids"], ["t01"])
                self.assertTrue(any("fixture-crate" in argv for argv, cwd in calls))
                self.assertNotIn("fixture-crate", helper.public)
                self.assertNotIn("fixture_case", helper.public)

    def test_missing_mobile_script_is_typed_and_blocks_launch(self):
        for machine in ("ios", "android"):
            with tempfile.TemporaryDirectory() as temporary:
                project = Path(temporary)
                capture = Mock()
                states = {}

                def stage(name, action):
                    try:
                        action()
                        states[name] = "PASS"
                    except ValueError as error:
                        self.assertEqual(str(error), "mobile-ci-script-required")
                        states[name] = "FAIL"

                execution.mobile(capture, project, machine, stage, dict(source_mode=True))
                self.assertEqual(states, {"mobile-" + machine + "-ci-script-required": "FAIL"})
                capture.run.assert_not_called()

    def test_private_mobile_script_runs_only_inside_driver_capture(self):
        with tempfile.TemporaryDirectory() as temporary:
            app = Path(temporary)
            options = dict(app=str(app), machine="ios", synthetic=False, sdk="", java="")
            with patch.object(mobile_driver, "command") as command, \
                    patch.object(mobile_driver, "prepare_device"):
                mobile_driver.main(options)
            argv, cwd, env = command.call_args.args
            self.assertEqual(argv, ["bash", str(app / "scripts/mobile-ci.sh"), "ios"])
            self.assertEqual(env["RUSTUP_TOOLCHAIN"], "1.99.1")
            self.assertNotIn("SOURCE_READ_01", env)

    def test_only_ios_preserves_nonsecret_user_identity_for_xcodegen(self):
        for machine in ("ios", "android", "", "macos-intel"):
            with patch.dict(os.environ, dict(VALIDATION_MACHINE=machine, USER="runner",
                            LOGNAME="runner", HOME="/Users/runner", SOURCE_READ_01="private")):
                environment = wrapper.clean_environment()
            self.assertEqual(environment.get("USER"), "runner" if machine == "ios" else None)
            self.assertEqual(environment.get("LOGNAME"), "runner" if machine == "ios" else None)
            self.assertEqual(environment["HOME"], "/Users/runner")
            self.assertNotIn("SOURCE_READ_01", environment)

    def test_distributions_install_and_verify_link_dependencies(self):
        for machine in catalog.CONTAINERS:
            capture = Mock()
            provision.libraries(capture, Path("state"), machine)
            commands = [call.args[0] for call in capture.run.call_args_list]
            sudo = ["sudo", "-n"]
            if machine == "debian":
                self.assertEqual(commands[0][6],
                                 str(provision.apt_downloads.ROOT / "apt_downloads/install.py"))
                self.assertEqual(commands[0][8:],
                                 list(provision.linux_qualification.TAURI_APT_PACKAGES))
            else:
                self.assertIn(sudo + provision.PACKAGES[machine], commands)
            # Package installation is the only privileged step; the check runs unprivileged.
            for command in commands[:-1]:
                self.assertEqual(command[:2], sudo)
            if machine == "opensuse":
                self.assertEqual(commands[0], sudo + ["zypper", "--non-interactive", "install",
                                                      "--force-resolution", "gawk"])
                self.assertTrue({"gcc", "gcc-c++", "make"}.issubset(commands[1]))
                self.assertNotIn("devel_basis", commands[0])
            self.assertEqual(commands[-1], ["pkg-config", "--exists", "gtk+-3.0",
                                            "webkit2gtk-4.1", "libsoup-3.0"])

    def test_linux_venue_installs_tauri_libraries_and_verifies_pkgconfig(self):
        capture = Mock()
        provision.libraries(capture, Path("state"), "linux")
        commands = [call.args[0] for call in capture.run.call_args_list]
        self.assertEqual(commands[0][6],
                         str(provision.apt_downloads.ROOT / "apt_downloads/install.py"))
        self.assertEqual(commands[0][8:],
                         list(provision.linux_qualification.TAURI_APT_PACKAGES))
        self.assertEqual(commands[-1], ["pkg-config", "--exists", "gtk+-3.0",
                                        "webkit2gtk-4.1", "libsoup-3.0"])

    def test_machine_inventory_refuses_missing_duplicate_or_active_source(self):
        for machine in catalog.EXTRA:
            chosen = selection.parse(machine)
            active, skipped = audit.synthetic_job_names(chosen)
            self.assertIn("synthetic (" + machine + ")", active)
            jobs = [dict(name=name) for name in active]
            skipped_jobs = [dict(name=name, conclusion="skipped", runner_id=0, steps=[])
                            for name in sorted(skipped)]
            audit.require_synthetic_job_inventory(jobs + skipped_jobs, chosen)
            for bad in (jobs + skipped_jobs[1:], jobs + skipped_jobs + [jobs[0]],
                        jobs + [dict(skipped_jobs[0], conclusion="success")] + skipped_jobs[1:]):
                with self.assertRaises(ValueError):
                    audit.require_synthetic_job_inventory(bad, chosen)

    def test_default_pipeline_bytes_match_reviewed_formatter_routing(self):
        text = (wrapper.ROOT / "kit/ci/three_platform.py").read_text()
        node = next(node for node in ast.parse(text).body
                    if isinstance(node, ast.FunctionDef) and node.name == "full_pipeline")
        digest = hashlib.sha256(ast.get_source_segment(text, node).encode()).hexdigest()
        self.assertEqual(digest, "47981cc7e1ee94161d5a0be14b8c687d9c5647890ec995eba02a029733574542")
        workflow = (wrapper.ROOT / ".github/workflows/core-three-platform.yml").read_text()
        self.assertNotIn("runner: [ubuntu-24.04, windows-2025, macos-15]", workflow)
        self.assertIn("matrix: ${{ fromJSON(needs.synthetic-selection.outputs.matrix) }}", workflow)
        self.assertNotIn("container: ${{ matrix.container }}", workflow)
        self.assertIn("sudo -n chmod a+rw /dev/kvm", workflow)
        self.assertNotIn("VALIDATION_TESTS:", workflow)
        self.assertNotIn("VALIDATION_PLATFORMS:", workflow)


if __name__ == "__main__":
    unittest.main()
