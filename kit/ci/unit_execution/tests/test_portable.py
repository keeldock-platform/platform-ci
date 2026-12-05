"""Portable selection, runner scope and prerequisite refusal with synthetic evidence."""

from dataclasses import replace
import json
from tempfile import TemporaryDirectory
import unittest

from kit.ci.unit_execution import portable
from kit.ci.unit_execution.policy import Budget
from kit.ci.unit_execution.tests.factory import replace_plan, setup


class PortableTests(unittest.TestCase):
    def setUp(self):
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.request, self.gate, self.runtime = setup(self.directory.name, batch_size=2)
        self.plan = self.request.manifest.data()["plan"]
        for entry in self.plan["Selected"]:
            entry["Commands"] = [dict(cwd="sample", argv=argv) for argv in (
                ["cargo", "nextest", "run", "--retries=0", "--locked", "-p", "sample",
                 "-E", "package(=sample)"],
                ["cargo", "test", "--doc", "--locked", "-p", "sample"])]
        capture = self.runtime.capture
        original = capture.run

        def run(argv, cwd, timeout):
            original(argv, cwd, timeout)
            return b"test result: ok. 1 passed; 0 failed"
        capture.run = run

    def execute(self):
        request = replace_plan(self.request, self.plan)
        gate = replace(self.gate, manifest_sha256=request.digest)
        return portable.run(request, gate, self.runtime)

    def test_exact_package_nextest_and_separate_doctests(self):
        self.assertTrue(self.execute()["passed"])
        self.assertEqual(len(self.runtime.capture.records), 4)
        self.assertEqual(self.runtime.hooks.events.count("prepare"), 1)
        self.assertEqual(self.runtime.hooks.events[-3:], ["close", "seal", "cleanup"])

    def test_slot_hook_runs_before_each_slot_commands_and_failure_blocks_the_rest(self):
        order = []
        capture = self.runtime.capture
        run = capture.run
        capture.run = lambda argv, cwd, timeout: order.append("run") or run(argv, cwd, timeout)
        self.runtime.hooks.slot = order.append
        self.assertTrue(self.execute()["passed"])
        self.assertEqual(order, [order[0], "run", "run", order[3], "run", "run"])
        self.assertEqual(len({order[0], order[3]}), 2)
        order.clear()
        self.runtime.hooks.slot = lambda slot: (_ for _ in ()).throw(RuntimeError("boot"))
        result = self.execute()
        self.assertFalse(result["passed"])
        self.assertEqual([item["state"] for item in result["outcomes"]], ["failed", "blocked"])
        self.assertEqual(order, [])

    def test_workspace_or_filter_disagreement_refuses_before_setup(self):
        for tail in (["--workspace"], ["--all"], ["-p", "other"], ["-pother"]):
            with self.subTest(tail=tail):
                self.plan["Selected"][0]["Commands"][0]["argv"].extend(tail)
                self.assertFalse(self.execute()["passed"])
                self.assertEqual(self.runtime.capture.records, [])
        self.assertNotIn("prepare", self.runtime.hooks.events)

    def test_mismatch_or_absent_doctest_refuses(self):
        self.plan["Selected"][0]["Commands"][0]["argv"][-1] = "package(=other)"
        self.assertFalse(self.execute()["passed"])
        self.plan["Selected"][0]["Commands"][0]["argv"][-1] = "package(=sample)"
        self.plan["Selected"][0]["Commands"].pop()
        self.assertFalse(self.execute()["passed"])
        self.assertEqual(self.runtime.capture.records, [])

    def test_shared_checks_and_wrong_platform_are_refused(self):
        for check in ("format", "lint", "types"):
            self.plan["Selected"][0]["Check"] = check
            self.assertFalse(self.execute()["passed"])
        self.assertEqual(self.runtime.capture.records, [])

    def test_npm_script_presence_is_checked_before_any_execution(self):
        for index, entry in enumerate(self.plan["Selected"]):
            entry["Commands"] = [dict(cwd="sample", argv=[
                "npm", "run", "test:unit", "--", "--retry=0"])]
            self.runtime.budgets[f"s{index:05d}"] = Budget(30, profile="node")
        self.assertFalse(self.execute()["passed"])
        path = self.runtime.project / "sample/package.json"
        path.write_text(json.dumps(dict(scripts={"test:unit": "synthetic-runner"})))
        self.assertTrue(self.execute()["passed"])

    def test_zero_test_evidence_and_original_failure_block_siblings(self):
        self.runtime.capture.run = lambda *args, **kwargs: b"0 passed"
        result = self.execute()
        self.assertFalse(result["passed"])
        self.assertEqual([item["state"] for item in result["outcomes"]], ["failed", "blocked"])

    def test_stale_or_failed_shared_gate_releases_zero_commands(self):
        request = replace_plan(self.request, self.plan)
        for state in ("failure", "skipped", "cancelled", "timed_out", None):
            gate = replace(self.gate, manifest_sha256=request.digest,
                           outcomes=dict(self.gate.outcomes, shared=state))
            self.assertFalse(portable.run(request, gate, self.runtime)["passed"])
        self.assertEqual(self.runtime.capture.records, [])

    def test_nextest_stderr_and_empty_doctest_are_supported(self):
        capture = self.runtime.capture
        capture.directory = self.runtime.project / "captured"
        capture.directory.mkdir()
        original = capture.run

        def run(argv, cwd, timeout):
            original(argv, cwd, timeout)
            index = len(capture.records) - 1
            (capture.directory / f"{index}.stderr").write_bytes(b"Summary 1 tests passed")
            return b"" if "nextest" in argv else b"test result: ok. 0 passed"
        capture.run = run
        self.assertTrue(self.execute()["passed"])

    def test_empty_nextest_cannot_borrow_doctest_execution(self):
        with self.assertRaises(ValueError):
            portable.portable_results([b"test result: ok. 0 passed", b"1 passed"], {1})

    def test_npm_workspace_redirection_refuses_before_execution(self):
        cwd = self.runtime.project / "sample"
        (cwd / "package.json").write_text(json.dumps(dict(scripts={"test": "synthetic"})))
        for extra in ("--workspace=other", "--workspaces", "--prefix=../other"):
            with self.assertRaises(ValueError):
                portable.npm_script(["npm", "run", "test", "--", extra], cwd)

    def test_reviewer_retry_options_are_refused_before_setup(self):
        argv = self.plan["Selected"][0]["Commands"][0]["argv"]
        original = list(argv)
        for extra in (["--retries", "2"], ["--retries=2"], ["--retries=0"]):
            argv[:] = original + extra
            self.assertFalse(self.execute()["passed"])
        argv[:] = [arg for arg in original if arg != "--retries=0"]
        self.assertFalse(self.execute()["passed"])
        self.assertEqual(self.runtime.capture.records, [])
        self.assertNotIn("prepare", self.runtime.hooks.events)

    def test_source_retry_defaults_are_overridden_by_explicit_zero(self):
        config = self.runtime.project / "sample/.config"
        config.mkdir()
        (config / "nextest.toml").write_text(
            '[profile.default]\nretries = 2\n[[profile.default.overrides]]\n'
            'filter = "all()"\nretries = 3\n')
        self.assertTrue(self.execute()["passed"])
        for record in self.runtime.capture.records:
            if "nextest" in record["argv"]:
                self.assertEqual(record["argv"].count("--retries=0"), 1)

    def test_reviewer_flaky_summary_preserves_first_failure_and_blocks_sibling(self):
        capture = self.runtime.capture
        original = capture.run

        def run(argv, cwd, timeout):
            original(argv, cwd, timeout)
            return b"1 tests passed (1 flaky; retried twice)"
        capture.run = run
        result = self.execute()
        self.assertFalse(result["passed"])
        self.assertEqual([item["state"] for item in result["outcomes"]], ["failed", "blocked"])
        self.assertEqual(result["outcomes"][0]["first_failure"], "retry-observed")
        self.assertEqual(result["outcomes"][0]["records"][0]["exit"], 0)
        self.assertEqual(len(capture.records), 2)

    def test_first_failure_cannot_be_hidden_by_success_summary(self):
        for output in (b"Summary 1 passed, 1 failed", b"RETRY [1/2] sample\n1 passed",
                       b"FLAKY [2/2] sample\n1 passed"):
            with self.subTest(output=output), self.assertRaises(ValueError):
                portable.portable_results([output])


if __name__ == "__main__":
    unittest.main()
