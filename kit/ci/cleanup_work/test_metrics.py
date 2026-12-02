import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cleanup_work as metrics
import three_platform


class CleanupMetricsTests(unittest.TestCase):
    def test_both_modes_bind_the_sample_and_keep_failed_close_failed(self):
        for source_mode in (False, True):
            with tempfile.TemporaryDirectory() as directory:
                sample = metrics.sample(directory)
            states = {"source-close": "FAIL"} if source_mode else {"acquisition": "PASS"}
            binding = three_platform.manifest_binding({}, source_mode, states, sample)
            self.assertEqual(binding["cleanup_work"], sample)
            self.assertEqual(binding["stages"], states)
            self.assertEqual(binding["mode"], "source" if source_mode else "synthetic")

    def test_real_metadata_counts_without_paths_or_file_contents(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "directory").mkdir()
            (root / "private-fixture").write_bytes(b"contents must not be read")
            (root / "directory/second").write_bytes(b"synthetic")
            with patch.object(Path, "open", side_effect=AssertionError("content read")):
                counts = metrics.sample(root)
            self.assertEqual({key: counts[key] for key in
                             ("entries", "files", "directories", "links", "other")},
                             dict(entries=3, files=2, directories=1, links=0, other=0))
            self.assertFalse(counts["capped"])
            self.assertFalse(counts["sample_error"])
            self.assertGreaterEqual(counts["sample_seconds"], 0)
            self.assertNotIn(directory, json.dumps(counts))
            self.assertNotIn("fixture", json.dumps(counts))
            self.assertTrue((root / "private-fixture").exists())

    def test_entry_limit_caps_sample_without_deleting_work(self):
        with tempfile.TemporaryDirectory() as directory:
            for index in range(4):
                (Path(directory) / str(index)).touch()
            with patch.object(metrics, "ENTRY_LIMIT", 2):
                counts = metrics.sample(directory)
            self.assertTrue(counts["capped"])
            self.assertEqual(counts["entries"], 2)
            self.assertEqual(len(list(Path(directory).iterdir())), 4)

    def test_expired_deadline_refuses_more_scanning(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(metrics.time, "monotonic", side_effect=[0, 2, 2]), \
                    patch.object(metrics.os, "scandir") as scan:
                counts = metrics.sample(directory)
            self.assertTrue(counts["capped"])
            self.assertEqual(counts["entries"], 0)
            scan.assert_not_called()

    def test_directory_link_is_counted_and_never_traversed(self):
        for junction in (False, True):
            entry = Mock()
            entry.is_symlink.return_value = not junction
            entry.is_junction.return_value = junction
            counts, pending = dict(entries=0, links=0), []
            with patch.object(metrics.os, "name", "nt"):
                metrics.record(entry, counts, pending)
            self.assertEqual(counts, dict(entries=1, links=1))
            self.assertEqual(pending, [])
            entry.is_dir.assert_not_called()
            entry.is_file.assert_not_called()

    def test_posix_does_not_require_a_windows_junction_api(self):
        entry = Mock(spec=["is_symlink", "is_dir", "is_file"])
        entry.is_symlink.return_value = False
        entry.is_dir.return_value = False
        entry.is_file.return_value = True
        counts = dict(entries=0, files=0)
        with patch.object(metrics.os, "name", "posix"):
            metrics.record(entry, counts, [])
        self.assertEqual(counts, dict(entries=1, files=1))
        with patch.object(metrics.os, "name", "nt"), self.assertRaises(OSError):
            metrics.is_link(entry)

    def test_unavailable_root_and_scan_error_have_no_dynamic_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(metrics.os, "scandir", side_effect=OSError("private-value")):
                counts = metrics.sample(directory)
            self.assertTrue(counts["sample_error"])
            self.assertNotIn("private", json.dumps(counts))
            missing = metrics.sample(Path(directory) / "unavailable")
            self.assertTrue(missing["sample_error"])
            self.assertEqual(missing["entries"], 0)
            with patch.object(Path, "is_symlink", return_value=True), \
                    patch.object(metrics.os, "scandir") as scan:
                self.assertTrue(metrics.sample(directory)["sample_error"])
            scan.assert_not_called()


if __name__ == "__main__":
    unittest.main()
