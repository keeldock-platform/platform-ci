"""L3 matrix rows are the executor's sole partition contract."""

from dataclasses import replace
from tempfile import TemporaryDirectory
import unittest

from kit.ci.unit_execution.native import run
from kit.ci.unit_results import manifest
from kit.ci.unit_results.matrix import matrix, resolve_row
from kit.ci.unit_results.tests import factory
from kit.ci.unit_execution.tests.factory import setup


class BatchingTests(unittest.TestCase):
    def test_default_matrix_and_executor_agree(self):
        with TemporaryDirectory() as directory:
            request, gate, runtime = setup(directory)
            rows = matrix(request.manifest)["include"]
            self.assertEqual(len(rows), 2)
            for index, row in enumerate(rows):
                current = replace(request, batch=row["slot"], row=dict(row))
                result = run(current, replace(gate, row=dict(row)), runtime)
                self.assertTrue(result["passed"])
                self.assertEqual([item["slot"] for item in result["outcomes"]],
                                 [f"s{index:05d}"])

    def test_every_row_resolves_exactly_once_for_mixed_platforms_and_nondefault_sizes(self):
        for size in (1, 2, 3, 256):
            with self.subTest(size=size), TemporaryDirectory() as directory:
                request, gate, runtime = setup(directory, count=7)
                plan = factory.plan(7)
                for index in (1, 3, 5):
                    plan["Selected"][index]["Platform"] = "windows-x64"
                expected = manifest.build(plan, request.identity, factory.classification())
                seen = []
                for row in matrix(expected, batch_size=size)["include"]:
                    current = replace(request, manifest=expected, digest=expected.sha256,
                                      batch=row["slot"], platform=row["platform"], row=dict(row))
                    trusted = replace(gate, manifest_sha256=expected.sha256, row=dict(row))
                    result = run(current, trusted, runtime)
                    self.assertTrue(result["passed"])
                    slots = [item["slot"] for item in result["outcomes"]]
                    self.assertEqual(slots, [slot for slot, _ in
                                           resolve_row(expected, row, expected.sha256)])
                    seen.extend(slots)
                self.assertEqual(sorted(seen), [f"s{i:05d}" for i in range(7)])

    def test_missing_or_mismatched_partition_refuses_before_provision(self):
        with TemporaryDirectory() as directory:
            request, gate, runtime = setup(directory)
            bad = (None, {}, {"slot": request.batch, "platform": request.platform},
                   dict(request.row, batch_size=256), dict(request.row, platform="windows-x64"))
            for row in bad:
                with self.subTest(row=row):
                    self.assertFalse(run(replace(request, row=row), gate, runtime)["passed"])
            self.assertNotIn("prepare", runtime.hooks.events)
            self.assertEqual(runtime.capture.records, [])

    def test_row_fields_refuse_even_when_trusted_gate_is_malformed(self):
        with TemporaryDirectory() as directory:
            request, gate, runtime = setup(directory)
            for row in (None, {}, dict(request.row, batch_size=True),
                        dict(request.row, slot="b00002"), dict(request.row, extra="sample")):
                with self.subTest(row=row):
                    self.assertFalse(run(replace(request, row=row),
                                         replace(gate, row=row), runtime)["passed"])
            self.assertEqual(runtime.capture.records, [])


if __name__ == "__main__":
    unittest.main()
