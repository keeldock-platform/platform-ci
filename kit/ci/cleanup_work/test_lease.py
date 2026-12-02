"""Cleanup watchdog contract; synthetic time avoids a thirty-second test sleep."""

import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import three_platform as subject


class LeaseCleanupTests(unittest.TestCase):
    def lease(self, root, code):
        lease = subject.SourceLease(subject.Capture(root / "capture"), root, {})
        lease.started = subject.time.monotonic()
        lease.record = dict(exit=None, cause="")
        lease.streams = [io.BytesIO(), io.BytesIO()]
        lease.process = Mock(returncode=code)
        lease.process.poll.return_value = code
        return lease

    def test_close_just_beyond_old_allowance_completes_with_diagnostic_receipt(self):
        with tempfile.TemporaryDirectory() as temporary:
            lease = self.lease(Path(temporary), 0)

            def complete(timeout):
                if timeout <= 30.001:
                    raise subject.subprocess.TimeoutExpired("fixture", timeout)
                return 0

            lease.process.wait.side_effect = complete
            lease.close()
            self.assertGreater(subject.CLEANUP_DIAGNOSTIC_SECONDS, 30.001)
            self.assertLessEqual(subject.CLEANUP_DIAGNOSTIC_SECONDS, 180)
            self.assertEqual(lease.record["close_allowance_kind"], "diagnostic")
            self.assertEqual(lease.record["close_allowance_seconds"], 180)
            self.assertTrue(lease.record["release_complete"])
            self.assertTrue(lease.record["lease_reaped"])
            self.assertEqual(lease.record["cause"], "")
            self.assertTrue(all(stream.closed for stream in lease.streams))

    def test_nonzero_close_refuses_release_even_after_process_exits(self):
        with tempfile.TemporaryDirectory() as temporary:
            lease = self.lease(Path(temporary), 1)
            lease.process.wait.return_value = 1
            with self.assertRaises(AssertionError):
                lease.close()
            self.assertEqual(lease.record["cause"], "close_nonzero")
            self.assertFalse(lease.record["release_complete"])
            self.assertEqual(lease.record["exit"], 1)
            self.assertTrue(lease.record["lease_reaped"])
            self.assertTrue(all(stream.closed for stream in lease.streams))


if __name__ == "__main__":
    unittest.main()
