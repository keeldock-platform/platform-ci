import json
from datetime import datetime, timezone
from pathlib import Path, PureWindowsPath
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import production_profile as profile


def browser_report(outcomes=None, when=None):
    outcomes = outcomes or {name: "passed" for name in ("chromium", "firefox", "webkit")}
    stamp = datetime.fromtimestamp(time.time() if when is None else when, timezone.utc).isoformat()
    tests = []
    for name, status in outcomes.items():
        tests.append({"projectId": name, "projectName": name, "expectedStatus": status,
                      "status": "expected" if status == "passed" else "skipped",
                      "results": [{"status": status, "errors": [], "startTime": stamp}]})
    return {"config": {"version": "1.65.1", "projects": [{"id": name, "name": name} for name in outcomes]},
            "suites": [{"specs": [{"ok": True, "tests": tests}]}], "errors": [],
            "stats": {"startTime": stamp, "duration": 0, "expected": sum(v == "passed" for v in outcomes.values()),
                      "skipped": sum(v == "skipped" for v in outcomes.values()), "unexpected": 0, "flaky": 0}}


class BrowserCapture:
    def __init__(self, output, failed=False):
        self.output, self.failed, self.commands = output, failed, []
        self.environment = {"CARGO_NET_OFFLINE": "true"}

    def run(self, argv, cwd, timeout):
        self.commands.append(argv)
        if len(argv) > 2 and argv[2] == "test":
            if self.failed:
                raise AssertionError("original process failure")
            return self.output
        return b"build stdout is separate from reporter JSON\n"


class ProfileTests(unittest.TestCase):
    def test_node_imports_file_url_with_spaces_and_fragment_characters(self):
        with tempfile.TemporaryDirectory() as directory:
            preload = Path(directory) / "owned run #1.mjs"
            preload.write_text("globalThis.preloadFixture = true;\n")
            result = subprocess.run(
                ["node", "--import", preload.resolve().as_uri(), "--input-type=module", "-e",
                 "if (globalThis.preloadFixture !== true) process.exit(7)"],
                capture_output=True, timeout=10, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            refused = subprocess.run(
                ["node", "--import", r"D:\owned run\preload.mjs", "--input-type=module", "-e", "0"],
                capture_output=True, timeout=10, check=False)
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn(b"ERR_UNSUPPORTED_ESM_URL_SCHEME", refused.stderr)

    def test_shell_uses_threads_and_windows_absolute_preload_before_entry(self):
        root = Path("fixture").resolve()
        scopes = {"shell": root / "runtime/apps/fixture"}
        for windows in (False, True):
            commands = []
            def run(argv, cwd, timeout):
                commands.append(argv)
                return b"Tests 1 passed"
            capture = type("Capture", (), {"run": staticmethod(run)})()
            with patch.object(profile, "node_scopes", return_value=scopes), \
                    patch.object(profile.os, "name", "nt" if windows else "posix"):
                profile.node_checks(capture, root, lambda name, action: action())
            argv = commands[-1]
            self.assertIn("--pool=threads", argv)
            self.assertNotIn("--pool=forks", argv)
            if windows:
                self.assertEqual(argv[:3], ["node", "--import",
                                 (root / "tools/node-test/no-net-use.mjs").as_uri()])
                self.assertTrue(argv[2].startswith("file:///"))
            else:
                self.assertNotIn("--import", argv)

    def test_windows_preload_is_a_file_url_but_script_argv_remain_paths(self):
        class ResolvedWindowsPath(PureWindowsPath):
            def resolve(self):
                return self
        root = ResolvedWindowsPath(r"D:\owned run\source #1")
        commands = []
        def run(argv, cwd, timeout):
            commands.append(argv)
            return b"Tests 1 passed"
        capture = type("Capture", (), {"run": staticmethod(run)})()
        with patch.object(profile, "node_scopes", return_value={"shell": root / "app"}), \
                patch.object(profile.os, "name", "nt"):
            profile.node_checks(capture, root, lambda name, action: action())
        command = commands[-1]
        self.assertEqual(command[:3], ["node", "--import",
                         "file:///D:/owned%20run/source%20%231/tools/node-test/no-net-use.mjs"])
        self.assertEqual(command[3], str(root / "node_modules/vitest/vitest.mjs"))
        self.assertIn("--pool=threads", command)

    def test_ambiguous_or_missing_scope_refuses(self):
        with self.assertRaises(AssertionError):
            profile.one([])
        with self.assertRaises(AssertionError):
            profile.one([1, 2])

    def test_private_package_paths_are_discovered_and_not_echoed(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for path, name, scripts in (("packages/a", "@fixture/ui-kit", {}),
                                         ("runtime/packages/b", "@fixture/host-ui", {}),
                                         ("runtime/apps/c", "@fixture/shell", {"test:foundation": "fixture"})):
                directory = root / path
                directory.mkdir(parents=True)
                (directory / "package.json").write_text(json.dumps({"name": name, "scripts": scripts}))
            self.assertEqual(set(profile.node_scopes(root)), {"kit", "host", "shell"})

    def test_missing_nonzero_test_result_refuses(self):
        for text in (b"Tests 0 passed", b"Tests 8 skipped", b"no tests", b"test result: ok. 0 passed"):
            with self.assertRaises(AssertionError):
                profile.nonzero_suite(text)
        profile.nonzero_suite(b"Tests  17 passed | 2 skipped")
        profile.rust_nonzero(b"test result: ok. 3 passed; 0 failed")
        with self.assertRaises(AssertionError):
            profile.rust_nonzero(b"test result: ok. 0 passed")


class BrowserResultTests(unittest.TestCase):
    def qualify(self, report, failed=False):
        output = report if type(report) is bytes else json.dumps(report).encode()
        capture, states = BrowserCapture(output, failed), {}
        def stage(name, action):
            try:
                action()
                states[name] = "PASS"
            except Exception:
                states[name] = "FAIL"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            host = root / "host"
            directory = host / "src/fixture"
            directory.mkdir(parents=True)
            (directory / "qualification.playwright.config.ts").write_text("fixture")
            (directory / "qualification").mkdir()
            for name in ("run.mjs", "build.mjs"):
                (directory / "qualification" / name).write_text("fixture")
            runtime_cli = root / "runtime/node_modules/@playwright/test"
            runtime_cli.mkdir(parents=True)
            (runtime_cli / "package.json").write_text('{"version":"1.65.1"}')
            profile.browser_check(capture, root, host, stage)
            self.assertEqual(capture.commands[-1][1], str(runtime_cli / "cli.js"))
        self.assertIn("--reporter=json", capture.commands[-1])
        return states["browser-qualification"]

    def test_all_skipped_refuses_completion(self):
        self.assertEqual(self.qualify(browser_report({name: "skipped" for name in profile.REQUIRED_BROWSER_PROJECTS})), "FAIL")
        self.assertEqual(self.qualify(b"Running 3 tests using 1 worker\n  3 skipped\n"), "FAIL")

    def test_zero_tests_refuses_completion(self):
        report = browser_report()
        report["suites"] = []
        report["stats"]["expected"] = 0
        self.assertEqual(self.qualify(report), "FAIL")

    def test_one_engine_all_skipped_refuses_aggregate_pass(self):
        self.assertEqual(self.qualify(browser_report({"chromium": "passed", "firefox": "skipped", "webkit": "passed"})), "FAIL")

    def test_malformed_unsupported_or_missing_result_refuses(self):
        for payload in (b"", b"{", b"[]", b'{"errors": [], "errors": []}', b"null"):
            with self.subTest(payload=payload):
                self.assertEqual(self.qualify(payload), "FAIL")
        for mutation in (lambda r: r.pop("stats"), lambda r: r["config"].update(version="2.0.0"),
                         lambda r: r["suites"][0]["specs"][0]["tests"][0].pop("results"),
                         lambda r: r["suites"][0]["specs"][0]["tests"][0]["results"][0].update(status="unsupported"),
                         lambda r: r.update(errors=[{"message": "fixture error"}]),
                         lambda r: r["stats"].update(expected=99)):
            report = browser_report()
            mutation(report)
            self.assertEqual(self.qualify(report), "FAIL")

    def test_valid_pass_requires_every_project(self):
        self.assertEqual(self.qualify(browser_report()), "PASS")
        self.assertEqual(self.qualify(browser_report({"chromium": "passed", "firefox": "passed"})), "FAIL")
        report = browser_report()
        report["config"]["projects"].append({"id": "extra", "name": "extra"})
        self.assertEqual(self.qualify(report), "FAIL")

    def test_individual_skips_do_not_waive_project_execution(self):
        report = browser_report()
        skipped = browser_report({"chromium": "skipped"})["suites"][0]["specs"][0]["tests"][0]
        report["suites"][0]["specs"][0]["tests"].append(skipped)
        report["stats"]["skipped"] = 1
        self.assertEqual(self.qualify(report), "PASS")

    def test_original_process_failure_cannot_be_replaced_by_passing_json(self):
        self.assertEqual(self.qualify(browser_report(), failed=True), "FAIL")

    def test_failed_attempt_cannot_be_hidden_by_a_later_pass(self):
        report = browser_report()
        test = report["suites"][0]["specs"][0]["tests"][0]
        test["results"].insert(0, dict(test["results"][0], status="failed"))
        self.assertEqual(self.qualify(report), "FAIL")

    def test_stale_or_oversize_reports_refuse(self):
        self.assertEqual(self.qualify(browser_report(when=time.time() - 3600)), "FAIL")
        with patch.object(profile, "MAX_BROWSER_RESULT_BYTES", 10):
            self.assertEqual(self.qualify(browser_report()), "FAIL")

    def test_absent_profile_never_reports_completion(self):
        capture = BrowserCapture(b"")
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaises(AssertionError):
                profile.browser_check(capture, Path(temporary), Path(temporary), lambda *args: self.fail("absent profile completed a stage"))
        self.assertEqual(capture.commands, [])

    def test_runtime_cli_refuses_wrong_missing_or_ambiguous_version(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifest = root / "runtime/node_modules/@playwright/test/package.json"
            manifest.parent.mkdir(parents=True)
            for text in ('{"version":"2.0.0"}', '{}', '{', '{"version":"1.65.1","version":"1.65.1"}'):
                manifest.write_text(text)
                with self.assertRaises((AssertionError, ValueError, KeyError)):
                    profile.runtime_playwright_cli(root)


if __name__ == "__main__":
    unittest.main()
