"""Linux legacy selection preserves its worker boundary and refuses full admission."""

import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "kit/confinement"))
from selection import binding, linux
import linux_source_build


class LegacySelectionTests(unittest.TestCase):
    def environment(self, root, platforms="all", tests=""):
        event = root / "event.json"
        event.write_text(json.dumps({"inputs": {"platforms": platforms, "tests": tests}}))
        worker = root / "worker"
        (worker / "ci").mkdir(parents=True)
        (worker / "ci/diagnostic-targets.json").write_text(json.dumps({
            "schema_version": 1, "targets": {"t01": {
                "workspace": "runtime", "crate": "fixture-private-927", "kind": "test",
                "name": "fixture_private_case_927"}}}))
        return dict(CI_MODE="source", GITHUB_EVENT_PATH=str(event), CI_SHA="a" * 40,
                    REQUESTED_SOURCE_SHA="b" * 40, GITHUB_RUN_ID="100", GITHUB_RUN_ATTEMPT="1",
                    GITHUB_WORKFLOW_REF="control/.github/workflows/linux-source-admission.yml@main",
                    WORKER_PATH=str(worker), CARGO_HOME=str(worker / ".kd-cargo-home"),
                    RUST_ROOT=str(root / "rust"), NODE_BIN=str(root / "node"), RUNNER_TEMP=str(root))

    def controls(self):
        session = Mock()
        session.run_host.return_value = types.SimpleNamespace(
            exit_code=0, timed_out=False,
            stdout=b"fixture-private-927\ntest result: ok. 1 passed; 0 failed; 0 ignored\n",
            stderr=b"")
        return dict(SourceBuildRefusal=linux_source_build.SourceBuildRefusal,
                    _validate_cargo_lock_sources=Mock(), _project_gate_directories=Mock(),
                    _ui_kit_workspace_present=Mock(return_value=False),
                    _job_elapsed_seconds=lambda: 0,
                    _gate_commands=Mock(return_value=(("format", ("cargo", "fmt")),)),
                    os=os, linux_probes=types.SimpleNamespace(LAUNCHER_SOURCE="launcher"),
                    linux_session=session, PROJECT_GATE_LIMITS="project",
                    PROJECT_GATE_TIMEOUT_SECONDS=1800, PROJECT_GATE_BUDGET_SECONDS=19800,
                    BROWSER_ROOT_ENV=linux_source_build.BROWSER_ROOT_ENV,
                    BROWSER_GATE_NAMES=linux_source_build.BROWSER_GATE_NAMES,
                    NPM_USER_CONFIG_NAME=linux_source_build.NPM_USER_CONFIG_NAME,
                    NPM_GLOBAL_CONFIG_NAME=linux_source_build.NPM_GLOBAL_CONFIG_NAME)

    def test_default_returns_to_unchanged_full_execution_without_reading_private_map(self):
        with tempfile.TemporaryDirectory() as temporary:
            env = self.environment(Path(temporary))
            with patch.object(binding.target_map, "read") as read:
                self.assertIsNone(linux.run(env, self.controls()))
            read.assert_not_called()

    def test_targeted_commands_keep_names_inside_confined_capture(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, public = Path(temporary), io.StringIO()
            env, controls = self.environment(root, "linux", "t01"), self.controls()
            with contextlib.redirect_stdout(public):
                self.assertEqual(linux.run(env, controls), 0)
            launch = controls["linux_session"].run_host.call_args.args[2]
            self.assertEqual(launch[-11:], (str(root / "rust/bin/cargo"), "test", "--offline",
                "--locked", "--no-fail-fast", "--manifest-path", "runtime/Cargo.toml", "-p",
                "fixture-private-927", "--test", "fixture_private_case_927"))
            self.assertNotIn("fixture-private", public.getvalue())
            record = json.loads((root / "kd-records/gates.json").read_text())
            self.assertEqual(record["selection"], dict(scope="diagnostic", platforms=["linux"],
                                                       target_ids=["t01"]))
            self.assertEqual(record["identity"]["REQUESTED_SOURCE_SHA"], "b" * 40)
            env["LINUX_API_FEATURE_GATE_NAMES"] = ",".join(linux_source_build.API_FEATURE_GATE_NAMES)
            self.assertEqual(linux_source_build._verified_gate_count(root / "kd-records", env), 0)

    def test_machine_only_selection_keeps_fixed_full_commands_but_cannot_admit(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, controls = Path(temporary), self.controls()
            env = self.environment(root, "linux")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(linux.run(env, controls), 0)
            controls["_gate_commands"].assert_called_once()
            self.assertEqual(json.loads((root / "kd-records/gates.json").read_text())[
                "selection"]["scope"], "diagnostic")

    def test_machine_only_browser_profile_keeps_pinned_browser_and_loopback(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, controls = Path(temporary), self.controls()
            env = self.environment(root, "linux")
            env["BROWSER_ROOT"] = str(root / "pinned-browser")
            controls["_ui_kit_workspace_present"].return_value = True
            controls["_browser_installed"] = Mock(return_value=True)
            worker = Path(env["WORKER_PATH"])
            commands = linux_source_build._gate_commands(
                worker, env["RUST_ROOT"], env["NODE_BIN"], True)
            controls["_gate_commands"].return_value = commands
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(linux.run(env, controls), 0)
            controls["_browser_installed"].assert_called_once_with(env["BROWSER_ROOT"])
            controls["_gate_commands"].assert_called_once_with(
                worker, env["RUST_ROOT"], env["NODE_BIN"], True)
            calls = controls["linux_session"].run_host.call_args_list
            self.assertEqual(len(calls), len(commands))
            for (name, unused), call in zip(commands, calls):
                environment = call.args[3]
                if name in linux_source_build.BROWSER_GATE_NAMES:
                    self.assertEqual(environment["PLAYWRIGHT_BROWSERS_PATH"], env["BROWSER_ROOT"])
                    self.assertEqual(environment["PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD"], "1")
                    self.assertIs(call.kwargs["loopback"], True)
                else:
                    self.assertNotIn("PLAYWRIGHT_BROWSERS_PATH", environment)
                    self.assertNotIn("PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD", environment)
                    self.assertNotIn("loopback", call.kwargs)

    def test_missing_or_invalid_pinned_browser_refuses_before_machine_only_commands(self):
        for browser_root in ("", "unavailable-browser"):
            with tempfile.TemporaryDirectory() as temporary:
                root, controls = Path(temporary), self.controls()
                env = self.environment(root, "linux")
                env["BROWSER_ROOT"] = browser_root
                controls["_ui_kit_workspace_present"].return_value = True
                controls["_browser_installed"] = Mock(return_value=False)
                with self.assertRaises(linux_source_build.SourceBuildRefusal):
                    linux.run(env, controls)
                controls["linux_session"].run_host.assert_not_called()

    def test_targeted_cargo_does_not_inherit_browser_environment_or_loopback(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, controls = Path(temporary), self.controls()
            env = self.environment(root, "linux", "t01")
            env["BROWSER_ROOT"] = str(root / "pinned-browser")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(linux.run(env, controls), 0)
            call = controls["linux_session"].run_host.call_args
            self.assertNotIn("PLAYWRIGHT_BROWSERS_PATH", call.args[3])
            self.assertNotIn("PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD", call.args[3])
            self.assertNotIn("loopback", call.kwargs)
            controls["_ui_kit_workspace_present"].assert_not_called()

    def test_invalid_selection_and_map_fail_before_project_execution(self):
        for platforms, tests in (("linux;id", "t01"), ("windows", "t01"), ("linux", "t02"),
                                 ("linux", "private-name"), ("linux,linux", "")):
            with tempfile.TemporaryDirectory() as temporary, self.subTest(platforms=platforms):
                env, controls = self.environment(Path(temporary), platforms, tests), self.controls()
                with self.assertRaises(linux_source_build.SourceBuildRefusal):
                    linux.run(env, controls)
                controls["linux_session"].run_host.assert_not_called()

    def test_binding_changes_for_selection_source_control_run_and_attempt(self):
        with tempfile.TemporaryDirectory() as temporary:
            env = self.environment(Path(temporary), "linux", "t01")
            chosen = binding.read(env, ("linux",))
            original = binding.record(env, chosen)["request_sha256"]
            for key in ("CI_SHA", "REQUESTED_SOURCE_SHA", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT",
                        "GITHUB_WORKFLOW_REF"):
                self.assertNotEqual(original, binding.record(dict(env, **{key: "changed"}),
                                                            chosen)["request_sha256"])
            self.assertNotEqual(original, binding.record(env, dict(chosen, target_ids=["t02"]))[
                "request_sha256"])

    def test_fixed_full_result_lines_are_unchanged(self):
        public = io.StringIO()
        with contextlib.redirect_stdout(public):
            self.assertEqual(linux.finish_full(dict(failed=0, gate_count=1), ["format"],
                                               (None, None), Mock()), 0)
        self.assertEqual(public.getvalue(), "linux-project-gates=passed gates=1 failed=0 offline=true\n")


if __name__ == "__main__":
    unittest.main()
