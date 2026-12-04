"""The donor matrix projection preserves every private slot without publishing identifiers."""

import json
import unittest

from kit.ci.unit_execution import full
from kit.ci.unit_execution.tests.test_full import snapshot
from kit.ci.unit_results import matrix
from kit.ci.unit_results.tests import factory
from kit.ci.unit_route import planning


class PlanningTests(unittest.TestCase):
    def test_mixed_matrix_preserves_all_venues_and_shared_release(self):
        expected = full.compile(snapshot(), factory.identity(), factory.classification())
        value = planning.routing(expected)
        rows = [entry for group in value.values() for entry in group["include"]]
        actual = [item["work"] for item in rows]
        self.assertCountEqual(actual, matrix.matrix(expected, full.BATCH_SIZE)["include"])
        self.assertEqual(len({row["slot"] for row in actual}), len(actual))
        self.assertEqual(len({row["venue"] for row in actual}), 12)
        self.assertTrue(all(row["work"]["execution"] == "shared"
                            for row in value["shared"]["include"]))
        self.assertTrue(all(row["work"]["execution"] != "shared"
                            for row in value["execute"]["include"]))
        self.assertTrue(any(row["container"] for row in rows))
        self.assertTrue(any(not row["container"] for row in rows))
        for row in rows:
            if row["container"]:
                # Same container shape as the legacy jobs: --init reaps pacman/gpg daemons
                # and an explicit PATH/HOME keeps bash resolvable in every image.
                self.assertEqual(row["container"]["options"], "--init")
                self.assertIn("/usr/bin", row["container"]["env"]["PATH"])
                self.assertEqual(row["container"]["env"]["HOME"], "/root")
        public = json.dumps(value)
        self.assertNotIn("sample-native", public)
        self.assertNotIn("sample-policy", public)


class FailureLineTests(unittest.TestCase):
    def test_failure_line_names_only_stage_and_exception_class(self):
        from kit.ci.unit_route import cli
        stages = cli.Stages()
        with self.assertRaises(KeyError):
            with stages.observe("acquire"):
                raise KeyError("secret-value")
        line = cli.failed_line(stages, ["KeyError", "seal:AssertionError"])
        self.assertEqual(line, "UNIT_ROUTE_FAILED stage=acquire error=KeyError seal:AssertionError")
        self.assertNotIn("secret", line)


if __name__ == "__main__":
    unittest.main()
