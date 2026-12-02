"""Synthetic inventories exercise coverage, launch bounds and failure aggregation."""

import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from runtime_format import driver
from machines import pipeline
import three_platform


def package(root, name, edition="2021", dependencies=()):
    return {"manifest_path": str(root / name / "Cargo.toml"), "dependencies": dependencies,
            "targets": [{"src_path": str(root / name / "src/lib.rs"), "edition": edition}]}


class FormattingTests(unittest.TestCase):
    def test_large_inventory_preserves_all_targets_editions_and_local_dependencies(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            external = root / "outside"
            packages = [package(root, str(index) + " long fixture " * 8,
                                "2024" if index % 2 else "2021") for index in range(400)]
            packages[0]["dependencies"] = [{"path": str(external)}, {"source": "registry"}]
            extra = package(root, "outside", "2018", [{"path": str(root)}])
            capture = Mock()
            capture.run.side_effect = [json.dumps({"packages": packages}).encode(),
                                       json.dumps({"packages": [extra]}).encode()]
            inventory = driver.inventory(capture, root, lambda: 10)
            self.assertEqual(len(inventory), 401)
            self.assertEqual(capture.run.call_count, 2)
            commands = list(driver.groups(inventory))
            actual = [(argv[4], path) for argv in commands for path in argv[5:]]
            self.assertEqual(actual, inventory)
            self.assertEqual(len(set(path for edition, path in actual)), 401)
            self.assertTrue(all(driver.units(argv) <= driver.MAX_UNITS for argv in commands))
            self.assertTrue(all(len(argv[5:]) <= driver.MAX_TARGETS for argv in commands))
            for call in capture.run.call_args_list:
                self.assertIn("--locked", call.args[0])
                self.assertIn("--offline", call.args[0])

    def test_windows_quoting_budget_counts_unicode_and_rejects_oversize_target(self):
        targets = [("2021", "C:\\long path\\" + "a\\\"😀" * 400) for _ in range(100)]
        commands = list(driver.groups(targets))
        self.assertGreater(len(commands), 1)
        self.assertEqual(sum(len(argv[5:]) for argv in commands), 100)
        self.assertTrue(all(driver.units(argv) <= driver.MAX_UNITS for argv in commands))
        with self.assertRaises(AssertionError):
            list(driver.groups([("2021", "x" * driver.MAX_UNITS)]))

    def test_diff_fails_stage_after_attempting_remaining_groups(self):
        capture = Mock()
        capture.records = [{"cause": "", "exit": 1, "cleanup_complete": True}]
        capture.run.side_effect = [AssertionError("real formatter diff"), b""]
        with patch.object(driver.platform, "system", return_value="Windows"), \
                patch.object(driver, "inventory", return_value=[("2021", "a"), ("2024", "b")]):
            with self.assertRaises(AssertionError):
                driver.check(capture, Path("fixture"))
        self.assertEqual(capture.run.call_count, 2)

    def test_cleanup_failure_blocks_further_formatter_commands(self):
        capture = Mock()
        capture.records = [{"cause": "capture_cleanup", "exit": 1, "cleanup_complete": False}]
        capture.run.side_effect = AssertionError("cleanup failed")
        with patch.object(driver.platform, "system", return_value="Windows"), \
                patch.object(driver, "inventory", return_value=[("2021", "a"), ("2024", "b")]):
            with self.assertRaises(AssertionError):
                driver.check(capture, Path("fixture"))
        self.assertEqual(capture.run.call_count, 1)

    def test_total_deadline_cannot_restart_for_each_group(self):
        capture = Mock()
        with patch.object(driver.platform, "system", return_value="Windows"), \
                patch.object(driver, "inventory", return_value=[("2021", "a"), ("2024", "b")]), \
                patch.object(driver.time, "monotonic", side_effect=[0, 1700, 1801]):
            with self.assertRaises(AssertionError):
                driver.check(capture, Path("fixture"))
        self.assertEqual(capture.run.call_count, 1)
        self.assertEqual(capture.run.call_args.kwargs["timeout"], 100)

    def test_both_pipelines_route_each_format_scope_through_shared_driver(self):
        for implementation in (pipeline.rust, three_platform.full_pipeline):
            capture = Mock()
            capture.run.return_value = b"test result: ok. 1 passed"
            with patch.object(driver, "check") as check:
                if implementation == pipeline.rust:
                    implementation(capture, Path("fixture"), lambda name, action: action())
                else:
                    implementation(capture, Path("fixture"), lambda name, action: action(),
                                   dict(source_mode=False, directory=Path("fixture"),
                                        probe=lambda: None))
            self.assertEqual([call.args[1] for call in check.call_args_list],
                             [Path("fixture"), Path("fixture/runtime")])


if __name__ == "__main__":
    unittest.main()
