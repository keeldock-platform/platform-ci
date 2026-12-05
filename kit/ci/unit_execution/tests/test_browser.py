"""Variant isolation and mandatory UI evidence; no private browser suite is executed here."""

from dataclasses import replace
import json
from tempfile import TemporaryDirectory
import unittest

from kit.ci.unit_execution import browser
from kit.ci.unit_execution.policy import Budget
from kit.ci.unit_execution.tests.factory import replace_plan, setup
from kit.ci.unit_results.matrix import matrix


class BrowserTests(unittest.TestCase):
    def setUp(self):
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.request, self.gate, self.runtime = setup(self.directory.name, 3)
        self.plan = self.request.manifest.data()["plan"]
        self.evidence = dict(tests=1, interactions=True, visual=True, coverage=True)
        self.calls, self.variants = [], {}
        path = self.runtime.project / "sample/package.json"
        path.write_text(json.dumps(dict(scripts={"test:browser": "synthetic-runner"})))
        for index, name in enumerate(sorted(browser.BROWSERS)):
            slot = f"s{index:05d}"
            entry = self.plan["Selected"][index]
            entry.update(Platform="web-linux", Variant=name, Check="e2e")
            entry["Commands"] = [dict(cwd="sample", argv=[
                "npm", "run", "test:browser", "--", f"--project={name}",
                "--reporter=json", "--retries=0"])]
            self.runtime.budgets[slot] = Budget(30, profile="browser")
            self.variants[slot] = browser.Variant(name, name, self.validate)

    def validate(self, entry, outputs, window):
        self.calls.append((entry["Variant"], window))
        return self.evidence

    def execute(self, batch_size=256, batch="b00000"):
        request = replace_plan(self.request, self.plan)
        rows = matrix(request.manifest, batch_size=batch_size)["include"]
        row = next(row for row in rows if row["slot"] == batch)
        request = replace(request, platform=row["platform"], batch=row["slot"], row=dict(row))
        gate = replace(self.gate, manifest_sha256=request.digest, row=dict(row))
        return browser.run(request, gate, self.runtime, browser.Policy(self.variants))

    def test_all_three_nonempty_variants_and_one_selected_variant(self):
        self.assertTrue(self.execute(batch_size=1, batch="b00001")["passed"])
        self.assertEqual([name for name, _ in self.calls], ["firefox"])
        self.assertEqual(len(self.runtime.capture.records), 1)
        self.assertEqual(self.runtime.hooks.profiles, frozenset(("browser",)))

    def test_full_variant_set_produces_exact_results(self):
        self.assertTrue(self.execute()["passed"])
        self.assertEqual({name for name, _ in self.calls}, browser.BROWSERS)
        self.assertTrue(all(end >= start for _, (start, end) in self.calls))

    def test_missing_ui_gate_zero_or_skipped_proof_blocks(self):
        for proof in sorted(browser.PROOFS):
            self.evidence[proof] = False
            self.assertFalse(self.execute()["passed"])
            self.evidence[proof] = True
        self.evidence["tests"] = 0
        self.assertFalse(self.execute()["passed"])

    def test_unscoped_extra_project_or_retry_is_refused_before_setup(self):
        argv = self.plan["Selected"][0]["Commands"][0]["argv"]
        for extra in ("--project=unrelated", "--project", "--workspace"):
            argv.append(extra)
            self.assertFalse(self.execute()["passed"])
            argv.pop()
        argv.remove("--retries=0")
        self.assertFalse(self.execute()["passed"])
        self.assertNotIn("prepare", self.runtime.hooks.events)
        self.assertEqual(self.runtime.capture.records, [])

    def test_missing_script_variant_or_validator_is_refused(self):
        self.variants["s00000"] = replace(self.variants["s00000"], validate=None)
        self.assertFalse(self.execute()["passed"])
        self.assertEqual(self.runtime.capture.records, [])

    def test_reviewer_duplicate_retry_option_cannot_override_zero(self):
        argv = self.plan["Selected"][0]["Commands"][0]["argv"]
        for extra in (["--retries=2"], ["--retries", "2"], ["--retries=0"]):
            saved = list(argv)
            argv.extend(extra)
            self.assertFalse(self.execute()["passed"])
            argv[:] = saved
        self.assertEqual(self.runtime.capture.records, [])
        self.assertNotIn("prepare", self.runtime.hooks.events)

    def test_original_exit_seven_blocks_remaining_variants_and_finalizes(self):
        self.runtime.capture.fail = True
        result = self.execute()
        self.assertEqual([item["state"] for item in result["outcomes"]],
                         ["failed", "blocked", "blocked"])
        self.assertEqual(result["outcomes"][0]["records"][0]["exit"], 7)
        self.assertEqual(self.calls, [])
        self.assertEqual(self.runtime.hooks.events[-3:], ["close", "seal", "cleanup"])


if __name__ == "__main__":
    unittest.main()
