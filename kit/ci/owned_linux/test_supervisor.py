"""Real Linux root timeout proof; no packages, network or private source."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import three_platform
from owned_linux import supervisor

SUPERVISOR = Path(__file__).with_name("supervisor.py")


class SupervisorTests(unittest.TestCase):
    def setUp(self):
        kill = patch.object(supervisor.signal, "SIGKILL", 9, create=True)
        kill.start()
        self.addCleanup(kill.stop)

    def test_cleanup_reaps_newly_adopted_children_and_closes_pidfds(self):
        with patch.object(supervisor, "reap", side_effect=[False, False, True]), \
                patch.object(supervisor, "children", side_effect=[{101}, {202}]), \
                patch.object(supervisor.os, "pidfd_open", side_effect=[11, 22], create=True), \
                patch.object(supervisor.signal, "pidfd_send_signal", create=True) as kill, \
                patch.object(supervisor.os, "close") as close:
            supervisor.cleanup({})
        self.assertEqual([call.args[0] for call in kill.call_args_list], [11, 22])
        self.assertEqual([call.args[0] for call in close.call_args_list], [11, 22])

    def test_cleanup_denial_fails_closed_without_discarding_owned_handle(self):
        with patch.object(supervisor, "reap", return_value=False), \
                patch.object(supervisor, "children", return_value={101}), \
                patch.object(supervisor.os, "pidfd_open", return_value=11, create=True), \
                patch.object(supervisor.signal, "pidfd_send_signal",
                             side_effect=PermissionError("fixture"), create=True), \
                patch.object(supervisor.os, "close") as close:
            with self.assertRaises(PermissionError):
                supervisor.cleanup({})
        close.assert_called_once_with(11)

    def test_child_exit_race_still_requires_a_reap(self):
        with patch.object(supervisor, "reap", side_effect=[False, True]) as reap, \
                patch.object(supervisor, "children", return_value={101}), \
                patch.object(supervisor.os, "pidfd_open", return_value=11, create=True), \
                patch.object(supervisor.signal, "pidfd_send_signal",
                             side_effect=ProcessLookupError("exited"), create=True), \
                patch.object(supervisor.os, "close") as close:
            supervisor.cleanup({})
        self.assertEqual(reap.call_count, 2)
        close.assert_called_once_with(11)

    @unittest.skipUnless(sys.platform == "linux", "Linux subreaper/pidfd proof runs hosted")
    def test_root_escaped_descendant_timeout_is_killed_and_readers_join(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            marker = root / "child.pid"
            child = ("import os,signal,sys,time; os.setsid(); "
                     "assert os.geteuid()==0; signal.signal(signal.SIGTERM,signal.SIG_IGN); "
                     "open(sys.argv[1],'w').write(str(os.getpid())); time.sleep(30)")
            parent = ("import os,sys,time\n"
                      "os.posix_spawn(sys.executable,[sys.executable,'-c'," + repr(child) +
                      ",sys.argv[1]],os.environ)\n"
                      "while not os.path.exists(sys.argv[1]): time.sleep(0.01)\n"
                      "time.sleep(30)\n")
            capture = three_platform.Capture(root / "capture")
            command = ["sudo", "-n", sys.executable, "-B", str(SUPERVISOR), "2", "--",
                       sys.executable, "-c", parent, str(marker)]
            with self.assertRaises(AssertionError):
                capture.run(command, root, timeout=15)
            record = capture.records[-1]
            self.assertEqual(record["exit"], 124)
            self.assertTrue(record["cleanup_complete"])
            self.assertTrue(record["readers_joined"])
            with self.assertRaises(ProcessLookupError):
                os.kill(int(marker.read_text()), 0)


if __name__ == "__main__":
    unittest.main()
