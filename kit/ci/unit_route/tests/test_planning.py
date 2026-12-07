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

    def test_execute_schedule_staggers_macos_arm64_and_prioritizes_long_runners(self):
        expected = full.compile(snapshot(), factory.identity(), factory.classification())
        execute = planning.routing(expected)["execute"]["include"]
        macos_positions = [i for i, row in enumerate(execute) if row["runner"] == "macos-15"]
        self.assertGreaterEqual(len(macos_positions), 2)
        self.assertEqual(macos_positions[-1], len(execute) - 1)
        # When more than WAVE_ONE rows exist, deferred macos-15 jobs bookend Wave 2.
        synthetic = [dict(runner="macos-15", work=dict(slot=f"m{i}", platform="macos"))
                     for i in range(3)]
        synthetic += [dict(runner="ubuntu-24.04", work=dict(slot=f"u{i}", platform="linux"))
                      for i in range(25)]
        scheduled = planning._schedule_execute(synthetic)
        positions = [i for i, row in enumerate(scheduled) if row["runner"] == "macos-15"]
        self.assertEqual(positions, [0, planning.WAVE_ONE, len(scheduled) - 1])

    def test_publish_emits_public_shas_for_scheduled_rollup_and_rejects_bad_keys(self):
        import os
        from pathlib import Path
        import tempfile
        from unittest.mock import patch
        from kit.ci.unit_route import cli
        expected = full.compile(snapshot(), factory.identity(), factory.classification())
        binding = planning.public_binding(expected)
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "github-output"
            with patch.dict(os.environ, dict(GITHUB_OUTPUT=str(out))):
                cli.publish("plan", expected, None, Path(tmp))
            lines = dict(line.split("=", 1) for line in out.read_text().splitlines())
            self.assertEqual(
                set(lines), {"shared", "execute", "manifest_sha256", "source_sha", "base_sha"})
            self.assertEqual(lines["manifest_sha256"], binding["manifest_sha256"])
            self.assertEqual(lines["source_sha"], binding["source_sha"])
            self.assertEqual(lines["base_sha"], binding["base_sha"])
            with self.assertRaises(ValueError):
                planning.publish(dict(shared={}, execute={}, manifest_sha256="x"), out)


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
