"""Opaque publication and complete bounded batch expansion."""

import json
import unittest

from kit.ci.unit_results.manifest import build
from kit.ci.unit_results.matrix import matrix, resolve
from factory import classification, identity, manifest, plan


class MatrixTests(unittest.TestCase):
    def test_256_rows_fit_and_257_refuse_without_truncation(self):
        self.assertEqual(len(matrix(manifest(256))["include"]), 256)
        with self.assertRaisesRegex(ValueError, "limit"):
            matrix(manifest(257))

    def test_batching_preserves_all_work_and_private_resolution(self):
        expected = manifest(513)
        rows = matrix(expected, batch_size=3)["include"]
        self.assertEqual(len(rows), 171)
        resolved = [item for row in rows
                    for item in resolve(expected, row["slot"], expected.sha256, batch_size=3)]
        self.assertEqual([slot for slot, _ in resolved], [f"s{i:05d}" for i in range(513)])
        self.assertEqual([entry for _, entry in resolved], expected.data()["plan"]["Selected"])

    def test_job_budget_reserves_control_jobs_and_batches_never_mix_platforms(self):
        source = plan(4)
        source["Selected"][2]["Platform"] = "web-linux"
        source["Selected"][3]["Platform"] = "web-linux"
        expected = build(source, identity(), classification())
        with self.assertRaises(ValueError):
            matrix(expected, max_rows=3)
        rows = matrix(expected, batch_size=2, max_rows=2)["include"]
        self.assertEqual(len(rows), 2)
        for row in rows:
            entries = resolve(expected, row["slot"], expected.sha256, batch_size=2)
            self.assertEqual({entry["Platform"] for _, entry in entries}, {row["platform"]})

    def test_only_safe_opaque_slots_and_platforms_are_published(self):
        source = plan()
        canary = "PRIVATE_CANARY_7b302"
        source["Selected"][0]["Unit"] = canary
        source["Selected"][0]["Commands"][0]["argv"].append(canary)
        expected = build(source, identity(), classification())
        published = matrix(expected)
        row = {"slot": "b00000", "platform": "linux-debian", "batch_size": 1}
        self.assertEqual(published, {"include": [row]})
        self.assertNotIn(canary, json.dumps(published))
        self.assertEqual(matrix(expected), matrix(expected))

    def test_unsafe_slots_and_limits_refuse_with_fixed_diagnostics(self):
        with self.assertRaisesRegex(ValueError, "^unit-manifest-binding$"):
            resolve(manifest(), "b00000", "f" * 64)
        for slot in ("b0", "b00001", "b00000\n", "../sample", "b00000;id", None, 0):
            with self.subTest(slot=slot), self.assertRaisesRegex(ValueError, "^unit-matrix-slot$"):
                resolve(manifest(), slot, manifest().sha256)
        for value in (0, -1, 257, True, "2"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                matrix(manifest(), batch_size=value)
            with self.subTest(value=value), self.assertRaises(ValueError):
                matrix(manifest(), max_rows=value)


if __name__ == "__main__":
    unittest.main()
