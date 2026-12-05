"""Cross-owner fixtures bind shared/executor rows and reconcile the unchanged full manifest."""

from dataclasses import replace
import json
from tempfile import TemporaryDirectory
import unittest

from kit.ci.unit_execution import browser, native, portable, shared
from kit.ci.unit_execution.policy import Budget
from kit.ci.unit_execution.tests.composition import fixture, outputs
from kit.ci.unit_execution.tests.factory import setup
from kit.ci.unit_results import admission
from kit.ci.unit_results.matrix import resolve_row
from kit.ci.unit_results.tests import factory


class CompositionTests(unittest.TestCase):
    def execute(self, families, shared_state="success"):
        request, policy, partitions = fixture(families)
        with TemporaryDirectory() as directory:
            _, _, runtime = setup(directory, count=3 + len(families))
            path = runtime.project / "sample/package.json"
            path.write_text(json.dumps(dict(scripts={
                "test:unit": "synthetic-runner", "test:browser": "synthetic-runner"})))
            original = runtime.capture.run

            def capture(argv, cwd, timeout):
                original(argv, cwd, timeout)
                return b"1 passed"
            runtime.capture.run = capture
            runtime.budgets = {slot: Budget(30, profile="policy") for slot in policy.checks}
            gate = shared.Gate(request.identity, request.digest,
                               dict(preflight="success", plan="success"), request.row)
            combined = shared.run(request, gate, runtime, policy)
            self.assertTrue(combined["passed"])
            seen = [item["slot"] for item in combined["outcomes"]]
            for kind, rows in partitions.items():
                for row in rows["include"]:
                    slot = resolve_row(request.manifest, row, request.digest)[0][0]
                    profile = dict(native="rust", portable="node", browser="browser")[kind]
                    runtime.budgets[slot] = Budget(30, profile=profile)
                    current = replace(request, batch=row["slot"], platform=row["platform"], row=row)
                    gate = native.Gate(request.identity, request.digest,
                                       dict(preflight="success", plan="success",
                                            shared=shared_state), row)
                    if kind == "browser":
                        proof = lambda entry, output, window: dict(
                            tests=1, interactions=True, visual=True, coverage=True)
                        variants = browser.Policy({
                            slot: browser.Variant("firefox", "firefox", proof)})
                        result = browser.run(current, gate, runtime, variants)
                    else:
                        result = dict(native=native.run, portable=portable.run)[kind](
                            current, gate, runtime)
                    self.assertEqual(result["passed"], shared_state == "success")
                    seen.extend(item["slot"] for item in result["outcomes"])
            return request, seen, runtime.capture.records

    def test_partition_rows_execute_once_and_full_manifest_admits(self):
        request, seen, _ = self.execute(("portable", "browser", "native"))
        self.assertEqual(sorted(seen), [f"s{i:05d}" for i in range(6)])
        evidence = admission.Evidence(request.manifest, factory.results(request.manifest),
                                      request.identity, request.digest)
        admission.verify(factory.needs(request.manifest), evidence)

    def test_shared_only_linux_still_requires_actual_platform_aggregate(self):
        request, seen, _ = self.execute(())
        self.assertEqual(len(seen), 3)
        self.assertEqual(outputs()["has_portable"], "true")
        evidence = admission.Evidence(request.manifest, factory.results(request.manifest),
                                      request.identity, request.digest)
        needs = factory.needs(request.manifest)
        admission.verify(needs, evidence)
        del needs["executor-linux-debian"]
        with self.assertRaisesRegex(ValueError, "unit-admission-needs"):
            admission.verify(needs, evidence)

    def test_bad_shared_releases_zero_executor_commands(self):
        for state in ("failure", "skipped", "cancelled", "timed_out", None):
            with self.subTest(state=state):
                _, seen, records = self.execute(("portable", "browser", "native"), state)
                self.assertEqual(len(seen), 3)
                self.assertEqual(len(records), 3)


if __name__ == "__main__":
    unittest.main()
