"""Dispatch parser, workflow wiring and captured source execution regressions."""

import contextlib
import io
import itertools
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import unittest
from unittest.mock import patch

from diagnostic import audit, execution, selection, target_map
import three_platform as wrapper


def render_provider_surfaces(env):
    """Model public dispatch JSON and runner env preambles from the real workflow wiring."""
    workflow = (wrapper.ROOT / ".github/workflows/core-three-platform.yml").read_text()
    inputs = {"tests": env["VALIDATION_TESTS"], "platforms": env["VALIDATION_PLATFORMS"]}
    rendered = json.dumps({"workflow_dispatch": {"inputs": inputs}}) + workflow
    for key, field in re.findall(r"(\w+): \$\{\{ inputs\.(tests|platforms) }}", workflow):
        rendered += "\nenv:\n  " + key + ": " + inputs[field]
    rendered += json.dumps(sorted(audit.source_job_names(selection.parse(**inputs))))
    return rendered


class SelectionTests(unittest.TestCase):
    def test_default_selects_every_machine_in_canonical_order(self):
        chosen = selection.parse()
        self.assertEqual(chosen["platforms"], [
            "linux", "windows", "macos", "windows-arm", "linux-arm", "macos-intel",
            "fedora", "arch", "debian", "opensuse", "ios", "android"])
        self.assertEqual([row["runner"] for row in selection.matrix(chosen)["include"]], [
            "ubuntu-24.04", "windows-2025", "macos-15", "windows-11-arm", "ubuntu-24.04-arm",
            "macos-15-intel", "ubuntu-24.04", "ubuntu-24.04", "ubuntu-24.04", "ubuntu-24.04",
            "macos-15", "ubuntu-24.04"])
        self.assertEqual(chosen["scope"], "full")
        self.assertEqual(chosen["targets"], [])
        self.assertEqual(selection.parse(",".join(reversed(chosen["platforms"]))), chosen)

    def test_original_three_machines_are_a_diagnostic_run(self):
        for order in itertools.permutations(selection.RUNNERS):
            chosen = selection.parse(",".join(order))
            self.assertEqual(chosen["platforms"], list(selection.RUNNERS))
            self.assertEqual(chosen["scope"], "diagnostic")
            self.assertEqual([row["runner"] for row in selection.matrix(chosen)["include"]],
                             ["ubuntu-24.04", "windows-2025", "macos-15"])
            with self.assertRaises(ValueError):
                audit.require_full_manifest({"binding": dict(chosen, mode="source")})

    def test_every_platform_subset_and_order(self):
        for size in range(1, 4):
            for subset in itertools.permutations(selection.RUNNERS, size):
                with self.subTest(subset=subset):
                    result = selection.parse(",".join(subset))
                    expected = [key for key in selection.RUNNERS if key in subset]
                    self.assertEqual(result["platforms"], expected)
                    self.assertEqual([row["runner"] for row in selection.matrix(result)["include"]],
                                     [selection.RUNNERS[key] for key in expected])
                    self.assertEqual(result["scope"], "diagnostic")

    def test_only_fixed_platform_names(self):
        for value in ("", "All", "all,linux", "linux,linux", "ubuntu-24.04", "../linux",
                      "linux,", " linux", "windows;id", "$(id)", "macos\n", "linux, windows"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                selection.parse(value)

    def test_anonymous_target_ids_and_bounds(self):
        result = selection.parse("all", "t01,t07")
        self.assertEqual(result["scope"], "diagnostic")
        self.assertEqual(result["target_ids"], ["t01", "t07"])
        self.assertEqual(result["targets"], [])
        ten = ",".join("t%02d" % value for value in range(10))
        self.assertEqual(len(selection.parse(tests=ten)["target_ids"]), 10)

    def test_target_bounds_and_injection_refusals(self):
        invalid = ["root:fixture", "runtime:fixture --test fixture_case", "t01;id", "$(id)",
                   "t01 --config x", "..", "t1", "t001", "T01", " t01", "t01 ",
                   "t01,t01", "t01,", "t01, t02", "t01\n", "t01\x00", "ｔ01",
                   ",".join("t%02d" % value for value in range(11))]
        for value in invalid:
            with self.subTest(value=value), self.assertRaises(ValueError):
                selection.parse(tests=value)

    def test_source_only_and_fixed_publication(self):
        with self.assertRaises(ValueError):
            selection.from_environment({"VALIDATION_TESTS": "t01"})
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            env = {"VALIDATION_MODE": "source", "VALIDATION_PLATFORMS": "windows",
                   "VALIDATION_TESTS": "t01",
                   "GITHUB_OUTPUT": str(root / "output"),
                   "GITHUB_STEP_SUMMARY": str(root / "summary")}
            selection.publish(env)
            published = (root / "output").read_text()
            self.assertIn('matrix={"include":[{"runner":"windows-2025","source_timeout":120,'
                          '"synthetic_timeout":30}]}', published)
            self.assertIn("full=false", published)
            self.assertIn("macos=false", published)
            self.assertIn("label=DIAGNOSTIC core", published)
            self.assertIn("targeted=true", published)
            self.assertIn("DIAGNOSTIC", (root / "summary").read_text())
            self.assertNotIn("private-crate", published + (root / "summary").read_text())

    def test_production_reads_ids_from_event_without_env_preamble(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "event.json"
            env = {"VALIDATION_MODE": "source", "GITHUB_EVENT_PATH": str(path)}
            path.write_text(json.dumps({"inputs": {"platforms": "windows", "tests": "t07"}}))
            self.assertEqual(selection.from_environment(env)["target_ids"], ["t07"])
            for value in ("fixture-crate --test fixture_case", "t01;id", "t01,t01"):
                path.write_text(json.dumps({"inputs": {"tests": value}}))
                with self.assertRaisesRegex(ValueError, "^diagnostic-targets$"):
                    selection.from_environment(env)
            for payload in (b"{}", b"[]", b"x" * (1024 * 1024 + 1)):
                path.write_bytes(payload)
                with self.assertRaises(ValueError):
                    selection.from_environment(env)


class SourceExecutionTests(unittest.TestCase):
    def execute_source(self, root, tests="", platforms="all", options=None):
        options = dict(options or {})
        if platforms == "all":
            options["environment"] = dict({"VALIDATION_MACHINE": "macos"},
                                          **options.get("environment", {}))
        project = root / "source"
        (project / "runtime").mkdir(parents=True)
        (project / "ci").mkdir()
        mapping = options.get("mapping", {"schema_version": 1, "targets": {
            "t01": {"workspace": "runtime", "crate": "fixture-crate",
                    "kind": "test", "name": "fixture_case"},
            "t02": {"workspace": "root", "crate": "fixture-api", "kind": "lib"}}})
        (project / "ci/diagnostic-targets.json").write_text(json.dumps(mapping))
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
        env.update(options.get("environment", {}))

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
            if options.get("failed_acquisition"):
                lease.return_value.acquire.side_effect = AssertionError("fixture")
            stack.enter_context(patch.object(wrapper.production_profile, "node_checks",
                                            side_effect=node_checks))
            stack.enter_context(patch.object(wrapper.production_profile, "collect_reports"))
            def windows_checks(capture, project, stage):
                stage("windows-lease", lambda: None)
                stage("windows-hold", lambda: None)

            stack.enter_context(patch.object(wrapper.production_profile, "windows_checks",
                                            side_effect=windows_checks))
            stack.enter_context(patch.object(wrapper, "seal", side_effect=lambda *args:
                                            manifests.append(json.loads(json.dumps(args[-1])))))
            public = io.StringIO()
            errors = io.StringIO()
            stack.enter_context(contextlib.redirect_stdout(public))
            stack.enter_context(contextlib.redirect_stderr(errors))
            selection.publish(env)
            status = wrapper.execute()
            lease.return_value.close.assert_called_once()
        self.public = public.getvalue() + errors.getvalue()
        self.public += (root / "output").read_text()
        if (root / "summary").exists():
            self.public += (root / "summary").read_text()
        self.public += render_provider_surfaces(env)
        return status, calls, manifests[0]

    def test_defaults_keep_all_full_cargo_argv(self):
        with tempfile.TemporaryDirectory() as temporary, patch.object(target_map, "read") as read:
            status, calls, binding = self.execute_source(Path(temporary))
            read.assert_not_called()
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
                Path(temporary), "t01,t02",
                "windows")
        self.assertEqual(status, 0)
        self.assertEqual(binding["scope"], "diagnostic")
        self.assertEqual(binding["platforms"], ["windows"])
        self.assertEqual(binding["target_ids"], ["t01", "t02"])
        self.assertEqual(binding["targets"][0], {
            "workspace": "runtime", "crate": "fixture-crate",
            "args": ["--test", "fixture_case"]})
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
        with tempfile.TemporaryDirectory() as temporary, patch.object(target_map, "read") as read:
            status, calls, binding = self.execute_source(
                Path(temporary), "t01", "windows", {"failed_acquisition": True})
            read.assert_not_called()
        self.assertEqual(status, 1)
        self.assertFalse(any(argv[:3] == ["cargo", "+1.99.1", "test"] for argv, cwd in calls))
        self.assertEqual(binding["stages"]["acquisition"], "FAIL")

    def test_rendered_provider_surfaces_never_disclose_resolved_names(self):
        crate, test = "synthetic-secret-crate-927", "synthetic_secret_case_927"
        valid = {"workspace": "runtime", "crate": crate, "kind": "test", "name": test}
        scenarios = [({"t01": valid}, "t01", 0),
                     ({"t01": valid}, "t09", 1),
                     ({"t01": dict(valid, crate=crate + ";id")}, "t01", 1),
                     ({"t01": dict(valid, unexpected=test)}, "t01", 1),
                     ({"t01": valid, "t02": dict(valid, crate=crate + ";id")}, "t01", 1)]
        for entries, ids, expected in scenarios:
            with self.subTest(ids=ids, expected=expected), tempfile.TemporaryDirectory() as temp:
                status, calls, binding = self.execute_source(Path(temp), ids, "windows", {
                    "mapping": {"schema_version": 1, "targets": entries}})
                self.assertEqual(status, expected)
                for sentinel in (crate, test):
                    self.assertNotIn(sentinel, self.public)
                self.assertIn('"tests": "' + ids + '"', self.public)
                self.assertNotIn("VALIDATION_TESTS:", self.public)
                self.assertIn("DIAGNOSTIC", self.public)
                self.assertEqual(binding["scope"], "diagnostic")
                if expected == 0:
                    self.assertIn(crate, json.dumps(binding))
                    self.assertTrue(any(crate in argv for argv, cwd in calls))
                else:
                    self.assertFalse(any(argv[:3] == ["cargo", "+1.99.1", "test"]
                                         for argv, cwd in calls))


class TargetMapTests(unittest.TestCase):
    def mapping(self, value=None):
        return {"schema_version": 1, "targets": {"t01": value or {
            "workspace": "root", "crate": "fixture-crate", "kind": "package"}}}

    def test_schema_and_exact_cargo_argv(self):
        for kind, args in (("package", []), ("lib", ["--lib"]),
                           ("test", ["--test", "fixture_case"])):
            value = {"workspace": "runtime", "crate": "fixture-crate", "kind": kind}
            if kind == "test":
                value["name"] = "fixture_case"
            result = target_map.decode(json.dumps(self.mapping(value)).encode())["t01"]
            self.assertEqual(execution.command(result), [
                "cargo", "+1.99.1", "test", "--locked", "--no-fail-fast", "-p",
                "fixture-crate", *args])
        value = {"workspace": "root", "crate": "a" * 64, "kind": "test", "name": "b" * 64}
        target_map.decode(json.dumps(self.mapping(value)).encode())

    def test_schema_refuses_duplicates_unknown_fields_and_invalid_entries(self):
        valid = self.mapping()["targets"]["t01"]
        invalid = [dict(self.mapping(), schema_version=True), dict(self.mapping(), extra=1),
                   {"schema_version": 1, "targets": {}},
                   {"schema_version": 2, "targets": {"t01": valid}},
                   {"schema_version": 1, "targets": {"descriptive": valid}}]
        for field, values in {"workspace": ["other", "../runtime"],
                              "crate": ["a;id", "$(id)", "--config", "a b", "..", "a" * 65],
                              "kind": ["bin", "--config", None]}.items():
            invalid.extend(self.mapping(dict(valid, **{field: value})) for value in values)
        invalid += [self.mapping(dict(valid, extra="fixture")),
                    self.mapping(dict(valid, name="fixture"))]
        for name in ("..", "a b", "a;id", "$(id)", "--config", "a" * 65, None):
            invalid.append(self.mapping(dict(valid, kind="test", name=name)))
        for data in invalid:
            with self.subTest(data=data), self.assertRaises(ValueError):
                target_map.decode(json.dumps(data).encode())
        for payload in (b'{"schema_version":1,"schema_version":1,"targets":{}}',
                        b'{"schema_version":1,"targets":{"t01":{},"t01":{}}}',
                        b'{"schema_version":1,"targets":{"t01":{"crate":"a","crate":"b"}}}'):
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                target_map.decode(payload)

    def test_private_file_is_fixed_confined_regular_and_bounded(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "ci").mkdir()
            path = root / "ci/diagnostic-targets.json"
            for payload in (None, b"x" * (target_map.LIMIT + 1), b"{broken secret-fixture"):
                if payload is not None:
                    path.write_bytes(payload)
                with self.assertRaisesRegex(ValueError, "^diagnostic-map$"):
                    target_map.read(root)
            path.unlink()
            path.mkdir()
            with self.assertRaises(ValueError):
                target_map.read(root)
            path.rmdir()
            path.write_text(json.dumps(self.mapping()))
            self.assertEqual(target_map.read(root)["t01"]["crate"], "fixture-crate")
            fake = type("Reparse", (), {"st_mode": stat.S_IFREG, "st_file_attributes": 0x400})()
            with patch.object(Path, "lstat", return_value=fake), self.assertRaises(ValueError):
                target_map.ordinary(path)

    @unittest.skipIf(os.name == "nt", "symlink creation privileges vary on Windows")
    def test_symlinked_file_and_parent_are_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            outside = root / "outside"
            outside.mkdir()
            (outside / "diagnostic-targets.json").write_text(json.dumps(self.mapping()))
            project = root / "source"
            (project / "ci").mkdir(parents=True)
            path = project / "ci/diagnostic-targets.json"
            path.symlink_to(outside / "diagnostic-targets.json")
            with self.assertRaises(ValueError):
                target_map.read(project)
            path.unlink()
            (project / "ci").rmdir()
            (project / "ci").symlink_to(outside, target_is_directory=True)
            with self.assertRaises(ValueError):
                target_map.read(project)

    def test_unknown_id_errors_contain_only_anonymous_id(self):
        with tempfile.TemporaryDirectory() as temporary:
            capture = type("Capture", (), {"directory": Path(temporary)})()
            with patch.object(target_map, "read", return_value={}), self.assertRaisesRegex(
                    ValueError, "^diagnostic-id-t09$"):
                target_map.resolve(Path(temporary), selection.parse(tests="t09"), capture)


class WorkflowTests(unittest.TestCase):
    def test_exact_job_inventory_and_validated_matrix(self):
        text = (wrapper.ROOT / ".github/workflows/core-three-platform.yml").read_text()
        jobs = text.split("\njobs:\n", 1)[1]
        self.assertEqual(re.findall(r"^  ([a-z-]+):$", jobs, re.MULTILINE),
                         ["source-selection", "core", "core-macos", "synthetic-selection",
                          "synthetic-qualify", "synthetic-macos", "core-fedora", "core-arch",
                          "core-debian", "core-opensuse", "synthetic-fedora", "synthetic-arch",
                          "synthetic-debian", "synthetic-opensuse", "admission"])
        self.assertIn("matrix: ${{ fromJSON(needs.source-selection.outputs.matrix) }}", jobs)
        self.assertIn("matrix: ${{ fromJSON(needs.source-selection.outputs.macos_matrix) }}", jobs)
        self.assertIn("needs: source-selection", jobs)
        self.assertNotRegex(text, r"run:.*\$\{\{.*inputs\.")
        self.assertEqual(text.count("environment: source-read-core"), 6)
        self.assertIn("needs.source-selection.outputs.label, matrix.machine || matrix.runner)", jobs)

    def test_admission_guard_refuses_diagnostics_or_missing_scope(self):
        full = dict(selection.parse(), mode="source")
        self.assertEqual(audit.require_full_manifest({"binding": full}), full)
        for binding in (dict(selection.parse("windows"), mode="source"),
                        dict(selection.parse("linux,windows,macos"), mode="source"),
                        dict(selection.parse(tests="t01"), mode="source"),
                        {key: value for key, value in full.items() if key != "scope"},
                        dict(full, targets=[{"workspace": "root", "crate": "a", "args": []}]),
                        dict(full, target_ids=["t01"]),
                        dict(full, platforms=["windows"]), dict(full, mode="synthetic")):
            with self.subTest(binding=binding), self.assertRaises(ValueError):
                audit.require_full_manifest({"binding": binding})

    def test_synthetic_auditor_accounts_for_every_active_and_skipped_job(self):
        active, skipped = audit.synthetic_job_names(selection.parse())
        jobs = [{"name": name} for name in active]
        skipped_jobs = [{"name": name, "conclusion": "skipped", "runner_id": 0, "steps": []}
                        for name in skipped]
        audit.require_synthetic_job_inventory(jobs + skipped_jobs)
        self.assertEqual(len(active), 13)
        for invalid in (jobs, jobs + skipped_jobs + [{"name": "surprise"}],
                        jobs + skipped_jobs[1:], jobs[1:] + skipped_jobs,
                        jobs + skipped_jobs + [skipped_jobs[0]],
                        jobs + [dict(skipped_jobs[0], conclusion="success")] + skipped_jobs[1:]):
            with self.subTest(jobs=invalid), self.assertRaises(ValueError):
                audit.require_synthetic_job_inventory(invalid)


if __name__ == "__main__":
    unittest.main()
