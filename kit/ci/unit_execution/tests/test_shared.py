"""Once-only shared scope and complete policy prerequisites."""

from dataclasses import replace
import copy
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
        self.checks, self.classifications, self.globals = {}, {}, {}
        self.inputs = frozenset(("sample/input.py", "unaffected/input.py"))
        self.runtime.budgets = {}
        from kit.ci.unit_execution.policy import Budget
        for index, family in enumerate(sorted(shared.FAMILIES)):
            slot = f"s{index:05d}"
            entry = self.plan["Selected"][index]
            entry.update(Check="lint", Variant="", Shard="")
            scope = "global" if family in shared.ALWAYS else "sample"
            if family in shared.ALWAYS:
                entry["Commands"] = [dict(cwd=".", argv=["node", f"{family}.mjs"])]
                self.globals[family] = shared.GlobalCheck(
                    copy.deepcopy(entry["Commands"]), self.inputs)
            self.checks[slot] = shared.Check(family, scope, copy.deepcopy(entry["Commands"]))
            self.classifications[slot] = shared.Classification(family, "shared")
            self.runtime.budgets[slot] = Budget(30, profile="policy")
        request = replace_plan(self.request, self.plan)
        self.row = self.policy().row(request.manifest)

    def policy(self):
        return shared.Policy(self.checks, self.classifications, self.inputs, self.globals)

    def execute(self):
        request = replace_plan(self.request, self.plan)
        request = replace(request, batch="shared", row=self.row)
        gate = shared.Gate(request.identity, request.digest,
                           dict(preflight="success", plan="success"), self.row)
        return shared.run(request, gate, self.runtime, self.policy())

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
        request = replace(replace_plan(self.request, self.plan), batch="shared", row=self.row)
        for state in ("failure", "skipped", "cancelled", "timed_out", None):
            gate = shared.Gate(request.identity, request.digest,
                               dict(preflight="success", plan=state), self.row)
            result = shared.run(request, gate, self.runtime, self.policy())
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
        self.classifications[slot] = shared.Classification("source", "portable")
        result = shared.partition(request, self.policy(), {slot: "portable"})
        self.assertEqual(result["native"], {"include": []})
        self.assertEqual(result["browser"], {"include": []})
        self.assertEqual(len(result["portable"]["include"]), 1)
        with self.assertRaises(ValueError):
            shared.partition(request, self.policy(), {})

    def test_reviewer_mandatory_labels_cannot_narrow_global_checks(self):
        for slot, check in list(self.checks.items()):
            if check.family in shared.ALWAYS:
                narrow = [dict(cwd=".", argv=["node", "check.mjs", "one-file.ts"])]
                self.checks[slot] = replace(check, scope="one-file.ts", commands=narrow)
                self.plan["Selected"][int(slot[1:])]["Commands"] = narrow
        self.assertFalse(self.execute()["passed"])
        self.assertEqual(self.runtime.capture.records, [])

    def test_global_label_alone_cannot_replace_independent_full_recipe(self):
        for slot, check in list(self.checks.items()):
            if check.family in shared.ALWAYS:
                narrow = [dict(cwd=".", argv=["node", "check.mjs", "one-file.ts"])]
                self.checks[slot] = replace(check, commands=narrow)
                self.plan["Selected"][int(slot[1:])]["Commands"] = narrow
        self.assertFalse(self.execute()["passed"])
        self.assertEqual(self.runtime.capture.records, [])

    def test_global_coverage_must_include_unaffected_inputs(self):
        for family, baseline in list(self.globals.items()):
            self.globals[family] = replace(baseline, covered=frozenset(("sample/input.py",)))
        self.assertFalse(self.execute()["passed"])
        self.assertEqual(self.runtime.capture.records, [])

    def test_reviewer_unclassified_helpers_on_three_native_venues_fail_planning(self):
        for index, platform in enumerate(("linux-debian", "macos-arm64", "windows-x64")):
            entry = plan(1, platform)["Selected"][0]
            entry.update(ID=f"helper-{index}", Unit="helper", Check="unit")
            entry["Commands"] = [dict(cwd=".", argv=["python3", "test_policy.py"])]
            self.plan["Selected"].append(entry)
        request = replace_plan(self.request, self.plan)
        routes = {f"s{i:05d}": "native" for i in range(len(shared.FAMILIES), len(
            self.plan["Selected"]))}
        with self.assertRaisesRegex(ValueError, "unit-suite-census"):
            shared.partition(request, self.policy(), routes)

    def test_every_independent_family_requires_shared_classification(self):
        for family in sorted(shared.FAMILIES):
            with self.subTest(family=family):
                slot = next(slot for slot, check in self.checks.items() if check.family == family)
                original = self.classifications[slot]
                self.classifications[slot] = shared.Classification(family, "native")
                with self.assertRaisesRegex(ValueError, "unit-independent-suite"):
                    self.policy().classify(self.plan["Selected"])
                self.classifications[slot] = original

    def test_unclassified_security_check_also_refuses_planning(self):
        extra = plan(1)["Selected"][0]
        extra.update(ID="security-unit", Unit="security", Check="unit")
        self.plan["Selected"].append(extra)
        with self.assertRaisesRegex(ValueError, "unit-suite-census"):
            self.policy().classify(self.plan["Selected"])


if __name__ == "__main__":
    unittest.main()
