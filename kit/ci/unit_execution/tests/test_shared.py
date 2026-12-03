"""Once-only shared scope and complete policy prerequisites."""

from dataclasses import replace
from tempfile import TemporaryDirectory
import unittest

from kit.ci.unit_execution import shared
from kit.ci.unit_execution.tests.factory import replace_plan, setup
from kit.ci.unit_results.tests.factory import plan


class SharedTests(unittest.TestCase):
    def setUp(self):
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.request, _, self.runtime = setup(self.directory.name)
        self.plan = plan(len(shared.FAMILIES))
        self.checks = {}
        self.runtime.budgets = {}
        from kit.ci.unit_execution.policy import Budget
        for index, family in enumerate(sorted(shared.FAMILIES)):
            slot = f"s{index:05d}"
            entry = self.plan["Selected"][index]
            entry.update(Check="lint", Variant="", Shard="")
            self.checks[slot] = shared.Check(family, "sample", entry["Commands"])
            self.runtime.budgets[slot] = Budget(30, profile="policy")

    def execute(self):
        request = replace_plan(self.request, self.plan)
        request = replace(request, batch="shared")
        gate = shared.Gate(request.identity, request.digest,
                           dict(preflight="success", plan="success"))
        return shared.run(request, gate, self.runtime, shared.Policy(self.checks))

    def test_every_family_runs_once_and_only_one_setup(self):
        result = self.execute()
        self.assertTrue(result["passed"])
        self.assertEqual(len(self.runtime.capture.records), len(shared.FAMILIES))
        self.assertEqual(self.runtime.hooks.events.count("prepare"), 1)
        self.assertEqual(len({item["slot"] for item in result["outcomes"]}), len(shared.FAMILIES))

    def test_duplicate_owner_scope_refuses_entire_job(self):
        self.checks["s00001"] = replace(self.checks["s00001"],
                                        family=self.checks["s00000"].family)
        self.assertFalse(self.execute()["passed"])
        self.assertEqual(self.runtime.capture.records, [])

    def test_missing_always_required_or_unowned_shared_is_failure(self):
        for slot, check in list(self.checks.items()):
            if check.family == "schema":
                del self.checks[slot]
                self.plan["Selected"][int(slot[1:])]["Check"] = "unit"
        self.assertFalse(self.execute()["passed"])
        self.assertEqual(self.runtime.capture.records, [])

    def test_repeated_platform_or_broad_scope_refuses_before_commands(self):
        self.plan["Selected"][0]["Platform"] = "windows-x64"
        self.assertFalse(self.execute()["passed"])
        self.plan["Selected"][0]["Platform"] = "linux-debian"
        self.checks["s00000"] = replace(self.checks["s00000"], scope="workspace")
        self.assertFalse(self.execute()["passed"])
        self.assertEqual(self.runtime.capture.records, [])

    def test_command_binding_and_workspace_flag_are_enforced(self):
        self.plan["Selected"][0]["Commands"][0]["argv"].append("--workspace")
        self.assertFalse(self.execute()["passed"])
        self.assertEqual(self.runtime.capture.records, [])

    def test_failed_plan_releases_nothing(self):
        request = replace(replace_plan(self.request, self.plan), batch="shared")
        for state in ("failure", "skipped", "cancelled", "timed_out", None):
            gate = shared.Gate(request.identity, request.digest,
                               dict(preflight="success", plan=state))
            result = shared.run(request, gate, self.runtime, shared.Policy(self.checks))
            self.assertFalse(result["passed"])
        self.assertEqual(self.runtime.capture.records, [])

    def test_failure_preserves_original_exit_and_blocks_remaining_checks(self):
        self.runtime.capture.fail = True
        result = self.execute()
        self.assertFalse(result["passed"])
        self.assertEqual(result["outcomes"][0]["records"][0]["exit"], 7)
        self.assertTrue(all(item["state"] == "blocked" for item in result["outcomes"][1:]))
        self.assertEqual(self.runtime.hooks.events[-3:], ["close", "seal", "cleanup"])

    def test_partition_excludes_all_shared_from_every_executor(self):
        extra = plan(1)["Selected"][0]
        extra.update(ID="extra-unit@linux-debian", Unit="extra")
        self.plan["Selected"].append(extra)
        request = replace_plan(self.request, self.plan)
        slot = f"s{len(shared.FAMILIES):05d}"
        result = shared.partition(request, shared.Policy(self.checks), {slot: "portable"})
        self.assertEqual(result["native"], {"include": []})
        self.assertEqual(result["browser"], {"include": []})
        self.assertEqual(len(result["portable"]["include"]), 1)
        with self.assertRaises(ValueError):
            shared.partition(request, shared.Policy(self.checks), {})


if __name__ == "__main__":
    unittest.main()
