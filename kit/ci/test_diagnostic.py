"""Dispatch parser, workflow wiring and captured source execution regressions."""

import contextlib
import io
import itertools
import json
import os
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch

from diagnostic import audit, execution, selection
import three_platform as wrapper


class SelectionTests(unittest.TestCase):
    def test_default_matrix_is_the_existing_order(self):
        self.assertEqual(selection.matrix(selection.parse()), {"runner": [
            "ubuntu-24.04", "windows-2025", "macos-15"]})
        self.assertEqual(selection.parse()["scope"], "full")
        self.assertEqual(selection.parse()["targets"], [])

    def test_every_platform_subset_and_order(self):
        for size in range(1, 4):
            for subset in itertools.permutations(selection.RUNNERS, size):
                with self.subTest(subset=subset):
                    result = selection.parse(",".join(subset))
                    expected = [key for key in selection.RUNNERS if key in subset]
                    self.assertEqual(result["platforms"], expected)
                    self.assertEqual(selection.matrix(result)["runner"],
                                     [selection.RUNNERS[key] for key in expected])
                    self.assertEqual(result["scope"], "diagnostic" if size < 3 else "full")

    def test_only_fixed_platform_names(self):
        for value in ("", "All", "all,linux", "linux,linux", "ubuntu-24.04", "../linux",
                      "linux,", " linux", "windows;id", "$(id)", "macos\n", "linux, windows"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                selection.parse(value)

    def test_exact_target_argv(self):
        result = selection.parse("all", "runtime:keeldock-service-store,"
                                 "runtime:keeldock-host-core --test root_lease_windows,"
                                 "root:keeldock-host-api --lib")
        self.assertEqual(result["scope"], "diagnostic")
        expected = [
            ["cargo", "+1.99.1", "test", "--locked", "--no-fail-fast", "-p",
             "keeldock-service-store"],
            ["cargo", "+1.99.1", "test", "--locked", "--no-fail-fast", "-p",
             "keeldock-host-core", "--test", "root_lease_windows"],
            ["cargo", "+1.99.1", "test", "--locked", "--no-fail-fast", "-p",
             "keeldock-host-api", "--lib"],
        ]
        self.assertEqual([execution.command(target) for target in result["targets"]], expected)

    def test_target_bounds_and_injection_refusals(self):
        good = "runtime:" + "a" * 64 + " --test " + "b" * 64
        self.assertEqual(len(selection.parse(tests=",".join([good] * 10))["targets"]), 10)
        invalid = ["root:crate;id", "root:$(id)", "root:crate --config x", "root:..",
                   "root:two words", "root:crate --test ..", "root:crate --test test-name",
                   "root:crate --lib --test a", "root:crate --test a --config x",
                   " root:crate", "root:crate ", "root:crate\n", "root:crate\t--lib",
                   "root:crate  --lib", "other:crate", "root:-crate", "root:UPPER",
                   "root:crate,", "root:" + "a" * 65, "root:a --test " + "b" * 65,
                   "root:a --test ", "root:a\x00", ",".join(["root:a"] * 11)]
        for value in invalid:
            with self.subTest(value=value), self.assertRaises(ValueError):
                selection.parse(tests=value)

    def test_source_only_and_fixed_publication(self):
        with self.assertRaises(ValueError):
            selection.from_environment({"VALIDATION_TESTS": "root:a"})
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            env = {"VALIDATION_MODE": "source", "VALIDATION_PLATFORMS": "windows",
                   "VALIDATION_TESTS": "runtime:private-crate",
                   "GITHUB_OUTPUT": str(root / "output"),
                   "GITHUB_STEP_SUMMARY": str(root / "summary")}
            selection.publish(env)
            published = (root / "output").read_text()
            self.assertIn('matrix={"runner":["windows-2025"]}', published)
            self.assertIn("label=DIAGNOSTIC core", published)
            self.assertIn("targeted=true", published)
            self.assertIn("DIAGNOSTIC", (root / "summary").read_text())
            self.assertNotIn("private-crate", published + (root / "summary").read_text())


class SourceExecutionTests(unittest.TestCase):
    def execute_source(self, root, tests="", platforms="all", failed_acquisition=False):
        project = root / "source"
        (project / "runtime").mkdir(parents=True)
        env = {"VALIDATION_MODE": "source", "VALIDATION_PLATFORMS": platforms,
               "VALIDATION_TESTS": tests, "GITHUB_EVENT_NAME": "workflow_dispatch",
               "GITHUB_REPOSITORY": "keeldock-platform/platform-ci",
               "GITHUB_REF": "refs/heads/main", "GITHUB_REF_TYPE": "branch",
               "GITHUB_RUN_ATTEMPT": "1", "GITHUB_RUN_ID": "123", "RUNNER_OS": "macOS",
               "GITHUB_SHA": "a" * 40, "REVIEWED_CONTROL_SHA": "a" * 40,
               "SOURCE_SHA": "b" * 40, "REVIEWED_SOURCE_SHA": "b" * 40,
               "BASE_SHA": "c" * 40, "REVIEWED_BASE_SHA": "c" * 40,
               "REVIEWED_SOURCE_MAP_SHA256": "d" * 64,
               "REVIEWED_ACTOR": "fixture", "GITHUB_ACTOR": "fixture",
               "GITHUB_TRIGGERING_ACTOR": "fixture", "SOURCE_READ_01": "fixture-only",
               "SOURCE_MAP": "fixture-only", "RUNNER_TEMP": str(root),
               "GITHUB_OUTPUT": str(root / "output"),
               "GITHUB_STEP_SUMMARY": str(root / "summary")}
        calls, manifests = [], []

        def run(unused, argv, cwd, **kwargs):
            calls.append((argv, cwd))
            if argv == ["node", "--version"]:
                return b"v24.22.1"
            if argv == ["cargo", "+1.99.1", "--version"]:
                return b"cargo 1.99.1"
            return b"test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"

        def node_checks(capture, project, stage):
            for scope in ("kit", "host", "shell"):
                stage(scope + "-typecheck", lambda: None)
                stage(scope + "-test", lambda: None)
            return {}

        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.dict(os.environ, env, clear=True))
            stack.enter_context(patch.object(wrapper.platform, "system", return_value="Darwin"))
            stack.enter_context(patch.object(wrapper.Capture, "run", run))
            stack.enter_context(patch.object(wrapper, "prepare_bridge"))
            lease = stack.enter_context(patch.object(wrapper, "SourceLease"))
            lease.return_value.acquire.return_value = project
            if failed_acquisition:
                lease.return_value.acquire.side_effect = AssertionError("fixture")
            stack.enter_context(patch.object(wrapper.production_profile, "node_checks",
                                            side_effect=node_checks))
            stack.enter_context(patch.object(wrapper.production_profile, "collect_reports"))
            stack.enter_context(patch.object(wrapper.production_profile, "windows_checks"))
            stack.enter_context(patch.object(wrapper, "seal", side_effect=lambda *args:
                                            manifests.append(json.loads(json.dumps(args[-1])))))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            status = wrapper.execute()
            lease.return_value.close.assert_called_once()
        return status, calls, manifests[0]

    def test_defaults_keep_all_full_cargo_argv(self):
        with tempfile.TemporaryDirectory() as temporary:
            status, calls, binding = self.execute_source(Path(temporary))
        self.assertEqual(status, 0)
        expected = [
            ["cargo", "+1.99.1", "fmt", "--all", "--check"],
            ["cargo", "+1.99.1", "check", "--workspace", "--all-targets", "--locked"],
            ["cargo", "+1.99.1", "clippy", "--workspace", "--all-targets", "--locked",
             "--", "-D", "warnings"],
            ["cargo", "+1.99.1", "test", "--workspace", "--locked", "--no-fail-fast"],
        ]
        cargo = [(argv, cwd) for argv, cwd in calls if argv[:2] == ["cargo", "+1.99.1"]
                 and argv[2] != "--version"]
        self.assertEqual([argv for argv, cwd in cargo], expected * 2)
        self.assertEqual([cwd.name for argv, cwd in cargo], ["source"] * 4 + ["runtime"] * 4)
        self.assertEqual(binding["scope"], "full")
        self.assertEqual(sum(argv[0] == "npm" for argv, cwd in calls), 2)

    def test_targeted_execution_and_encrypted_binding(self):
        with tempfile.TemporaryDirectory() as temporary:
            status, calls, binding = self.execute_source(
                Path(temporary), "runtime:crate --test root_lease_windows,root:api --lib",
                "windows")
        self.assertEqual(status, 0)
        self.assertEqual(binding["scope"], "diagnostic")
        self.assertEqual(binding["platforms"], ["windows"])
        self.assertEqual(binding["targets"], selection.parse(
            "windows", "runtime:crate --test root_lease_windows,root:api --lib")["targets"])
        project_calls = [(argv, cwd) for argv, cwd in calls if cwd.name in ("source", "runtime")]
        self.assertEqual([cwd.name for argv, cwd in project_calls], ["runtime", "source"])
        self.assertTrue(all(argv[:3] == ["cargo", "+1.99.1", "test"]
                            for argv, cwd in project_calls))
        self.assertFalse(any(argv[0] in ("node", "npm") for argv, cwd in calls))

    def test_partial_full_pipeline_still_marks_diagnostic(self):
        with tempfile.TemporaryDirectory() as temporary:
            status, calls, binding = self.execute_source(Path(temporary), platforms="macos")
        self.assertEqual(status, 0)
        self.assertEqual(binding["scope"], "diagnostic")
        self.assertTrue(any(argv[:3] == ["cargo", "+1.99.1", "clippy"] for argv, cwd in calls))

    def test_failed_acquisition_blocks_targeted_project_commands(self):
        with tempfile.TemporaryDirectory() as temporary:
            status, calls, binding = self.execute_source(
                Path(temporary), "runtime:crate", failed_acquisition=True)
        self.assertEqual(status, 1)
        self.assertFalse(any(argv[:3] == ["cargo", "+1.99.1", "test"] for argv, cwd in calls))
        self.assertEqual(binding["stages"]["acquisition"], "FAIL")


class WorkflowTests(unittest.TestCase):
    def test_exact_job_inventory_and_validated_matrix(self):
        text = (wrapper.ROOT / ".github/workflows/core-three-platform.yml").read_text()
        jobs = text.split("\njobs:\n", 1)[1]
        self.assertEqual(re.findall(r"^  ([a-z-]+):$", jobs, re.MULTILINE),
                         ["qualify", "source-selection", "core"])
        self.assertIn("matrix: ${{ fromJSON(needs.source-selection.outputs.matrix) }}", jobs)
        self.assertIn("needs: source-selection", jobs)
        self.assertNotRegex(text, r"run:.*\$\{\{.*inputs\.")
        self.assertEqual(text.count("environment: source-read-core"), 1)
        self.assertIn("needs.source-selection.outputs.label, matrix.runner)", jobs)

    def test_admission_guard_refuses_diagnostics_or_missing_scope(self):
        full = dict(selection.parse(), mode="source")
        self.assertEqual(audit.require_full_manifest({"binding": full}), full)
        for binding in (dict(selection.parse("windows"), mode="source"),
                        dict(selection.parse(tests="root:a"), mode="source"),
                        {key: value for key, value in full.items() if key != "scope"},
                        dict(full, targets=[{"workspace": "root", "crate": "a", "args": []}]),
                        dict(full, platforms=["windows"]), dict(full, mode="synthetic")):
            with self.subTest(binding=binding), self.assertRaises(ValueError):
                audit.require_full_manifest({"binding": binding})

    def test_synthetic_auditor_accounts_for_new_skipped_job(self):
        jobs = [{"name": "qualify (" + runner + ")"} for runner in selection.RUNNERS.values()]
        skipped = [{"name": name, "conclusion": "skipped", "runner_id": 0, "steps": []}
                   for name in ("Validate source scope", "core")]
        audit.require_synthetic_job_inventory(jobs + skipped)
        audit.require_synthetic_job_inventory(jobs + skipped[1:])
        unevaluated = dict(skipped[1], name=audit.SKIPPED_CORE_NAME)
        audit.require_synthetic_job_inventory(jobs + [skipped[0], unevaluated])
        for invalid in (jobs, jobs + skipped + [{"name": "surprise"}],
                        jobs + [dict(skipped[0], conclusion="success"), skipped[1]],
                        jobs + [skipped[0], dict(unevaluated, conclusion="success")],
                        jobs + skipped + [skipped[0]], jobs[1:] + skipped):
            with self.subTest(jobs=invalid), self.assertRaises(ValueError):
                audit.require_synthetic_job_inventory(invalid)


if __name__ == "__main__":
    unittest.main()
