"""Exact execution and fail-closed lifecycle contract against synthetic controls."""

from dataclasses import replace
from tempfile import TemporaryDirectory
import unittest

from kit.ci.unit_execution.native import run
from kit.ci.unit_execution.policy import Budget
from kit.ci.unit_execution.tests.factory import replace_plan, setup
from kit.ci.unit_results.matrix import matrix


class NativeTests(unittest.TestCase):
    def setUp(self):
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.request, self.gate, self.runtime = setup(self.directory.name, batch_size=2)

    def test_exact_batch_uses_argv_cwd_and_one_rust_setup(self):
        original_deadline = self.runtime.capture.deadline
        result = run(self.request, self.gate, self.runtime)
        self.assertTrue(result["passed"])
        self.assertEqual([item["slot"] for item in result["outcomes"]], ["s00000", "s00001"])
        self.assertEqual(self.runtime.hooks.profiles, frozenset(("rust",)))
        self.assertEqual(self.runtime.hooks.events.count("prepare"), 1)
        for record in self.runtime.capture.records:
            self.assertEqual(record["argv"], ["node", "test.mjs"])
            self.assertEqual(record["cwd"], str(self.runtime.project / "sample"))
            self.assertEqual(record["timeout"], 30)
        self.assertEqual(self.runtime.capture.deadline, original_deadline)
        self.assertEqual(self.runtime.hooks.events[-3:], ["close", "seal", "cleanup"])

    def test_selected_one_runs_no_sibling(self):
        row = matrix(self.request.manifest)["include"][1]
        request = replace(self.request, row=row, batch=row["slot"])
        result = run(request, replace(self.gate, row=dict(row)), self.runtime)
        self.assertTrue(result["passed"])
        self.assertEqual([item["slot"] for item in result["outcomes"]], ["s00001"])
        self.assertEqual(len(self.runtime.capture.records), 1)

    def test_failed_skipped_cancelled_missing_timeout_shared_release_no_work(self):
        for state in ("failure", "skipped", "cancelled", "timed_out", None):
            with self.subTest(state=state):
                gate = replace(self.gate, outcomes=dict(self.gate.outcomes, shared=state))
                result = run(self.request, gate, self.runtime)
                self.assertFalse(result["passed"])
                self.assertEqual(self.runtime.capture.records, [])
                self.assertNotIn("prepare", self.runtime.hooks.events)

    def test_old_attempt_or_other_manifest_releases_no_work(self):
        for gate in (replace(self.gate, identity=dict(self.gate.identity, attempt=2)),
                     replace(self.gate, manifest_sha256="0" * 64)):
            self.assertFalse(run(self.request, gate, self.runtime)["passed"])
        self.assertEqual(self.runtime.capture.records, [])

    def test_first_failure_preserves_original_exit_and_blocks_remaining_units(self):
        self.runtime.capture.fail = True
        result = run(self.request, self.gate, self.runtime)
        self.assertFalse(result["passed"])
        self.assertEqual([item["state"] for item in result["outcomes"]], ["failed", "blocked"])
        self.assertEqual(result["outcomes"][0]["records"][0]["exit"], 7)
        self.assertEqual(result["outcomes"][1]["records"], [])
        self.assertEqual(self.runtime.hooks.events[-3:], ["close", "seal", "cleanup"])

    def test_authority_boundary_or_setup_failure_never_runs_commands(self):
        for failure in ("authorize", "prepare", "current"):
            self.runtime.hooks.fail = failure
            self.assertFalse(run(self.request, self.gate, self.runtime)["passed"])
            self.assertEqual(self.runtime.capture.records, [])
            self.assertEqual(self.runtime.hooks.events[-1], "cleanup")

    def test_cleanup_close_and_seal_failure_never_becomes_pass(self):
        for failure in ("close", "seal", "cleanup"):
            self.runtime.hooks.fail = failure
            self.assertFalse(run(self.request, self.gate, self.runtime)["passed"])
            self.assertEqual(self.runtime.hooks.events[-1], "cleanup")

    def test_unsupported_or_wrong_venue_never_provisions(self):
        for platform in ("ios-simulator", "android-emulator", "windows-arm64", "web-linux"):
            request = replace(self.request, platform=platform)
            self.assertFalse(run(request, self.gate, self.runtime)["passed"])
        self.assertNotIn("prepare", self.runtime.hooks.events)

    def test_resource_weight_budget_or_unknown_profile_never_provisions(self):
        for budget in (Budget(0), Budget(30, weight=3), Budget(30, profile="privileged")):
            self.runtime.budgets["s00001"] = budget
            self.assertFalse(run(self.request, self.gate, self.runtime)["passed"])
        self.assertEqual(self.runtime.capture.records, [])
        self.assertNotIn("prepare", self.runtime.hooks.events)

    def test_all_commands_validated_before_first_provision_or_execution(self):
        plan = self.request.manifest.data()["plan"]
        plan["Selected"][1]["Commands"][0]["cwd"] = "../outside"
        request = replace_plan(self.request, plan)
        gate = replace(self.gate, manifest_sha256=request.digest)
        self.assertFalse(run(request, gate, self.runtime)["passed"])
        self.assertNotIn("prepare", self.runtime.hooks.events)
        self.assertEqual(self.runtime.capture.records, [])


if __name__ == "__main__":
    unittest.main()
