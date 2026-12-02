import contextlib
import ctypes
import io
import hashlib
import json
import os
import stat
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import three_platform as subject


def native_orphan_launch(arguments):
    # The fixture parent intentionally exits before this child. Use native spawn
    # and release native handles instead of discarding a live Popen object.
    return ("import os,sys,subprocess\nargv=" + repr(arguments) + "\n"
            "if os.name == 'nt':\n"
            " import _winapi\n startup=subprocess.STARTUPINFO()\n"
            " startup.dwFlags=subprocess.STARTF_USESTDHANDLES\n"
            " startup.hStdInput=_winapi.GetStdHandle(-10)\n"
            " startup.hStdOutput=_winapi.GetStdHandle(-11)\n"
            " startup.hStdError=_winapi.GetStdHandle(-12)\n"
            " for handle in (startup.hStdInput,startup.hStdOutput,startup.hStdError): os.set_handle_inheritable(handle,True)\n"
            " process,thread,pid,tid=_winapi.CreateProcess(sys.executable,subprocess.list2cmdline([sys.executable]+argv),None,None,True,0,None,None,startup)\n"
            " _winapi.CloseHandle(thread)\n _winapi.CloseHandle(process)\n"
            "else:\n os.posix_spawn(sys.executable,[sys.executable]+argv,os.environ)\n")


class QualificationTests(unittest.TestCase):
    def test_private_test_root_is_owned_injected_and_excluded_from_capture(self):
        with tempfile.TemporaryDirectory() as temporary, \
                patch.dict(os.environ, KEELDOCK_POLICY_TEST_ROOT="ambient-refused"):
            capture = subject.Capture(Path(temporary) / "capture")
            root = capture.test_root
            self.assertTrue(root.is_absolute() and root.is_dir())
            self.assertEqual(root.parent, capture.directory.parent.resolve())
            self.assertFalse(root.is_relative_to(capture.directory))
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o700)
            output = capture.run([sys.executable, "-c",
                                  "import os; print(os.environ['KEELDOCK_POLICY_TEST_ROOT'])"],
                                 Path(temporary))
            self.assertEqual(output.decode().strip(), str(root))
            capture.environment["KEELDOCK_POLICY_TEST_ROOT"] = "ambient-refused"
            with self.assertRaises(AssertionError):
                capture.run([sys.executable, "-c", "pass"], Path(temporary))
            (root / "owned-output").write_text("fixture")
            subject.cleanup_run(capture, Path(temporary) / "unused", True, True)
            self.assertFalse(root.exists())
            self.assertFalse(capture.directory.exists())

    def test_lease_timeout_preserves_cause_and_kills_reaps_closes_on_each_os(self):
        from unittest.mock import Mock
        for windows in (False, True):
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                lease = subject.SourceLease(subject.Capture(root / "capture"), root, {})
                lease.started = subject.time.monotonic()
                lease.record = dict(exit=None, cause="")
                lease.streams = [(root / suffix).open("wb") for suffix in ("out", "err")]
                process = Mock(pid=123, returncode=-9)
                process.wait.side_effect = [subject.subprocess.TimeoutExpired("fixture", 30), -9]
                process.poll.side_effect = [None, -9]
                lease.process = process
                with patch.object(subject.os, "name", "nt" if windows else "posix"), \
                        patch.object(subject.os, "killpg", create=True) as kill, \
                        patch.object(subject.signal, "SIGKILL", 9, create=True), \
                        patch.object(subject.subprocess, "run") as taskkill:
                    with self.assertRaises(subject.subprocess.TimeoutExpired):
                        lease.close()
                process.stdin.close.assert_called_once()
                self.assertEqual([call.kwargs["timeout"] for call in
                                  process.wait.call_args_list],
                                 [subject.CLEANUP_DIAGNOSTIC_SECONDS, 15])
                self.assertEqual(lease.record["cause"], "timeout")
                self.assertEqual(lease.record["original_cause"], "timeout")
                self.assertFalse(lease.record["release_complete"])
                self.assertGreaterEqual(lease.record["close_seconds"], 0)
                self.assertTrue(lease.record["lease_reaped"])
                self.assertTrue(all(stream.closed for stream in lease.streams))
                self.assertEqual(lease.record["exit"], -9)
                self.assertEqual(taskkill.call_count, int(windows))
                self.assertEqual(kill.call_count, int(not windows))

    def test_native_slow_close_and_held_stdin_fail_with_reaped_process(self):
        for held_stdin in (False, True):
            with tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                lease = subject.SourceLease(subject.Capture(root / "capture"), root, {})
                lease.started = subject.time.monotonic()
                lease.record = dict(exit=None, cause="")
                lease.streams = [(root / suffix).open("wb") for suffix in ("out", "err")]
                script = ("import sys,threading; print('WAIT_START', flush=True); "
                          "sys.stdin.buffer.read()")
                if not held_stdin:
                    script += "; print('CLOSE_START', flush=True); threading.Event().wait(60)"
                process = subject.subprocess.Popen(
                    [sys.executable, "-c", script], stdin=subject.subprocess.PIPE,
                    stdout=subject.subprocess.PIPE, stderr=lease.streams[1],
                    start_new_session=os.name != "nt")
                lease.process = process
                held = os.dup(process.stdin.fileno()) if held_stdin else None
                wait = process.wait
                def short_wait(timeout):
                    if timeout == subject.CLEANUP_DIAGNOSTIC_SECONDS and not held_stdin:
                        self.assertEqual(process.stdout.readline().strip(), b"CLOSE_START")
                    return wait(timeout=0.2 if timeout == subject.CLEANUP_DIAGNOSTIC_SECONDS
                                else timeout)
                try:
                    self.assertEqual(process.stdout.readline().strip(), b"WAIT_START")
                    with patch.object(process, "wait", side_effect=short_wait):
                        with self.assertRaises(subject.subprocess.TimeoutExpired):
                            lease.close()
                    self.assertIsNotNone(process.poll())
                    self.assertEqual(lease.record["original_cause"], "timeout")
                    self.assertTrue(lease.record["lease_reaped"])
                    self.assertTrue(all(stream.closed for stream in lease.streams))
                finally:
                    if held is not None:
                        os.close(held)
                    if process.poll() is None:
                        process.kill()
                    wait(timeout=15)
                    process.stdout.close()
                    for stream in lease.streams:
                        stream.close()

    def test_windows_system_paths_are_fixed_without_authority(self):
        values = {"SYSTEMROOT": "untrusted", "WINDIR": "untrusted", "ProgramData": "untrusted",
                  "PROGRAMDATA": "untrusted", "SOURCE_READ_01": "must-disappear",
                  "GITHUB_OUTPUT": "must-disappear", "SSH_AUTH_SOCK": "must-disappear",
                  "GIT_ASKPASS": "must-disappear", "GIT_TRACE": "must-disappear"}
        with patch.dict(os.environ, values, clear=True), patch.object(subject.os, "name", "nt"):
            environment = subject.clean_environment()
        self.assertEqual(environment["SYSTEMROOT"], r"C:\Windows")
        self.assertEqual(environment["WINDIR"], r"C:\Windows")
        self.assertEqual(environment["PROGRAMDATA"], r"C:\ProgramData")
        self.assertEqual(sum(key.upper() == "PROGRAMDATA" for key in environment), 1)
        self.assertNotIn("must-disappear", environment.values())
        self.assertNotIn("untrusted", environment.values())

    def stubborn_descendant(self, windows):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            marker = root / "descendant.pid"
            capture = subject.Capture(root / "capture")
            descendant = "import os,signal,sys,time; signal.signal(signal.SIGTERM,signal.SIG_IGN); open(sys.argv[1],'w').write(str(os.getpid())); time.sleep(30)"
            parent = (native_orphan_launch(["-c", descendant, str(marker)]) +
                      "import time\nfrom pathlib import Path\nmarker=Path(sys.argv[1])\n"
                      "deadline=time.monotonic()+20\nwhile not marker.exists() and time.monotonic()<deadline: time.sleep(0.01)\nassert marker.exists()\n")
            pid = None
            try:
                with self.assertRaises(AssertionError):
                    capture.run([sys.executable, "-c", parent, str(marker)], root, timeout=5 if windows else 2)
                pid = int(marker.read_text())
                self.assertEqual(capture.records[-1]["exit"], 0)  # direct parent exited before timeout
                self.assertEqual(capture.records[-1]["cause"], "timeout")
                self.assertTrue(capture.records[-1]["cleanup_complete"])
                self.assertTrue(capture.records[-1]["readers_joined"])
                self.assertNotIn(b"ResourceWarning", (capture.directory / "0.stderr").read_bytes())
                if windows:
                    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
                    kernel.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int32, ctypes.c_uint32]
                    kernel.OpenProcess.restype = ctypes.c_void_p
                    kernel.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
                    kernel.WaitForSingleObject.restype = ctypes.c_uint32
                    kernel.CloseHandle.argtypes = [ctypes.c_void_p]
                    kernel.CloseHandle.restype = ctypes.c_int32
                    handle = kernel.OpenProcess(0x100000, False, pid)  # SYNCHRONIZE
                    if handle:
                        try:
                            self.assertEqual(kernel.WaitForSingleObject(handle, 5000), 0)
                        finally:
                            self.assertTrue(kernel.CloseHandle(handle))
                    else:
                        self.assertEqual(ctypes.get_last_error(), 87)  # exited process no longer exists
                else:
                    with self.assertRaises(ProcessLookupError):
                        os.killpg(capture.records[-1]["owned_pid"], 0)
                    with self.assertRaises(ProcessLookupError):
                        os.kill(pid, 0)
            finally:
                if not windows and marker.exists():
                    # Fail the assertions above, but do not leave a failed probe running.
                    import signal
                    try:
                        os.kill(int(marker.read_text()), signal.SIGKILL)
                    except ProcessLookupError:
                        pass

    @unittest.skipIf(os.name == "nt", "POSIX process-group regression")
    def test_term_ignoring_descendant_after_parent_exit_is_killed(self):
        self.stubborn_descendant(windows=False)

    @unittest.skipUnless(os.name == "nt", "native Windows Job Object regression")
    def test_windows_job_kills_descendant_after_parent_exit(self):
        self.stubborn_descendant(windows=True)

    def test_windows_abi_layouts(self):
        ownership = subject.process_ownership
        self.assertEqual(ctypes.sizeof(ownership.Accounting), 48)
        self.assertEqual(ctypes.sizeof(ownership.ThreadEntry), 28)
        if ctypes.sizeof(ctypes.c_void_p) == 8:
            self.assertEqual(ctypes.sizeof(ownership.BasicLimits), 64)
            self.assertEqual(ctypes.sizeof(ownership.ExtendedLimits), 144)

    def test_failed_termination_confirmation_is_capture_error(self):
        if os.name == "nt":
            self.skipTest("POSIX confirmation error injection; native Windows job has independent coverage")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            capture = subject.Capture(root / "capture")
            with patch.object(subject.process_ownership.PosixGroup, "terminate", side_effect=subject.process_ownership.OwnershipError("fixture")):
                with self.assertRaises(AssertionError):
                    capture.run([sys.executable, "-c", "pass"], root)
            self.assertEqual(capture.records[-1]["cause"], "capture_cleanup")
            self.assertFalse(capture.records[-1]["cleanup_complete"])

    @unittest.skipIf(os.name == "nt", "POSIX signal-zero confirmation")
    def test_signal_permission_denied_never_confirms_group_absence(self):
        ownership = subject.process_ownership
        owner = object.__new__(ownership.PosixGroup)
        owner.pgid = 123
        owner.process = type("Exited", (), {"poll": lambda unused: 0})()
        with patch.object(ownership.os, "killpg", side_effect=PermissionError("fixture")):
            self.assertFalse(owner.empty())
            with self.assertRaises(ownership.OwnershipError):
                ownership.wait_empty(owner, seconds=0.01)

    def test_capture_waits_for_inherited_descendant_streams_and_releases_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            capture = subject.Capture(root / "capture")
            descendant = "import time,sys; time.sleep(0.2); print('late-out'); print('late-err',file=sys.stderr)"
            parent = native_orphan_launch(["-c", descendant]) + "sys.exit(3)"
            with self.assertRaises(AssertionError):
                capture.run([sys.executable, "-c", parent], root)
            self.assertEqual(capture.records[-1]["exit"], 3)
            self.assertIn(b"late-out", (capture.directory / "0.stdout").read_bytes())
            self.assertIn(b"late-err", (capture.directory / "0.stderr").read_bytes())
            self.assertNotIn(b"ResourceWarning", (capture.directory / "0.stderr").read_bytes())
            # Windows refuses this rename/delete while another process owns a
            # capture-file handle. No cleanup retry or ignored exception is used.
            for path in capture.directory.iterdir():
                moved = path.with_suffix(".closed")
                path.rename(moved)
                moved.unlink()

    def test_source_lease_preserves_every_admission_input_and_consumes_authority(self):
        raw = '{"schema_version":1,"concern":"core","root":"core","sources":[{"alias":"core","owner":"fixture","repository":"fixture","repository_id":1,"branch":"main","secret_slot":"SOURCE_READ_01"}]}'
        environment = {
            "GITHUB_REPOSITORY": "keeldock-platform/platform-ci", "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_REF": "refs/heads/main", "GITHUB_WORKFLOW_REF": "keeldock-platform/platform-ci/.github/workflows/core-three-platform.yml@refs/heads/main",
            "GITHUB_SHA": "a" * 40, "REVIEWED_CONTROL_SHA": "a" * 40,
            "SOURCE_SHA": "b" * 40, "REVIEWED_SOURCE_SHA": "b" * 40,
            "BASE_SHA": "c" * 40, "REVIEWED_BASE_SHA": "c" * 40,
            "REVIEWED_SOURCE_MAP_SHA256": hashlib.sha256(raw.encode()).hexdigest(),
            "SOURCE_MAP": raw, "SOURCE_READ_01": "fixture-only", "GITHUB_OUTPUT": "must-not-propagate"}
        expected = dict(environment)
        authority = subject.take_authority(environment)
        self.assertNotIn("SOURCE_MAP", environment)
        self.assertNotIn("SOURCE_READ_01", environment)
        with tempfile.TemporaryDirectory() as temporary, patch.dict(os.environ, environment, clear=True):
            root = Path(temporary)
            capture = subject.Capture(root / "capture")
            acquired = root / "owned-source/sources/core"
            acquired.mkdir(parents=True)
            (root / "acquired.json").write_text(json.dumps({"root": str(acquired), "sha": "b" * 40}))
            recorded = {}
            def launch(argv, **kwargs):
                # Snapshot at launch: the parent deliberately clears both dicts.
                recorded.update(argv=argv, environment=dict(kwargs["env"]))
                return object()
            lease = subject.SourceLease(capture, root, authority)
            try:
                with patch.object(subject.subprocess, "Popen", side_effect=launch):
                    self.assertEqual(lease.acquire(), acquired)
                child = recorded["environment"]
                for key, value in expected.items():
                    if key != "GITHUB_OUTPUT":
                        self.assertEqual(child[key], value)
                self.assertNotIn("GITHUB_OUTPUT", child)
                self.assertEqual(child["ACQUISITION_STATE"], str(root))
                self.assertEqual(child["TRUSTED_KIT_ROOT"], str(root / "public-kit"))
                self.assertEqual(len(recorded["argv"]), 1)
                self.assertEqual(authority, {})
                self.assertEqual(capture.records[-1]["purpose"], "trusted-acquisition-lease")
                self.assertEqual(capture.records[-1]["stderr"], "lease.stderr")
                self.assertNotIn("SOURCE_READ_01", subject.clean_environment())
            finally:
                for stream in lease.streams:
                    stream.close()

    def test_lease_launch_failure_clears_authority_and_retains_distinct_record(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            capture = subject.Capture(root / "capture")
            authority = {"SOURCE_READ_01": "fixture-only", "SOURCE_MAP": "fixture-only"}
            lease = subject.SourceLease(capture, root, authority)
            with patch.object(subject.subprocess, "Popen", side_effect=OSError("fixture launch refusal")):
                with self.assertRaises(OSError):
                    lease.acquire()
            self.assertEqual(authority, {})
            self.assertEqual(capture.records[-1]["purpose"], "trusted-acquisition-lease")
            self.assertEqual(capture.records[-1]["cause"], "launch")
            self.assertTrue(all(stream.closed for stream in lease.streams))

    def test_failed_lease_code_and_actual_exit_stay_in_capture(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            capture = subject.Capture(root / "capture")
            lease = subject.SourceLease(capture, root, {})
            class FailedProcess:
                stdin = None
                returncode = 1
                def poll(self):
                    return 1
                def wait(self, timeout):
                    return 1
            def launch(argv, **kwargs):
                kwargs["stderr"].write(b"FAIL SIGNATURE_POLICY\n")
                kwargs["stderr"].flush()
                return FailedProcess()
            with contextlib.redirect_stdout(io.StringIO()) as public, patch.object(subject.subprocess, "Popen", side_effect=launch):
                with self.assertRaises(AssertionError):
                    lease.acquire()
                exited_after = capture.records[-1]["seconds"]
                with self.assertRaises(AssertionError):
                    lease.close()
            self.assertEqual(public.getvalue(), "")
            self.assertEqual(capture.records[-1]["exit"], 1)
            self.assertEqual(capture.records[-1]["seconds"], exited_after)
            self.assertEqual(capture.records[-1]["purpose"], "trusted-acquisition-lease")
            self.assertEqual((capture.directory / "lease.stderr").read_bytes(), b"FAIL SIGNATURE_POLICY\n")
            self.assertTrue(all(stream.closed for stream in lease.streams))

    def test_both_streams_and_original_failure_are_retained(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            capture = subject.Capture(root / "capture")
            with contextlib.redirect_stdout(io.StringIO()) as public:
                with self.assertRaises(AssertionError):
                    capture.run([sys.executable, "-c", "import sys; print('private-out'); print('private-error', file=sys.stderr); sys.exit(9)"], root)
            self.assertEqual(public.getvalue(), "")
            self.assertEqual(capture.records[0]["exit"], 9)
            self.assertIn(b"private-out", (capture.directory / "0.stdout").read_bytes())
            self.assertIn(b"private-error", (capture.directory / "0.stderr").read_bytes())

    def test_exact_object_acquisition_and_synthetic_child_capture(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            seed = root / "seed"
            seed.mkdir()
            capture = subject.Capture(root / "capture")
            canary = "0123456789abcdef" * 4
            subject.fixture(seed, canary)
            capture.run(["git", "init", "--quiet"], seed)
            capture.run(["git", "add", "."], seed)
            capture.run(["git", "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "fixture"], seed)
            sha = capture.run(["git", "rev-parse", "HEAD"], seed).decode().strip()
            project = root / "project"
            subject.acquire(capture, seed, project, sha)
            capture.run([sys.executable, "probe.py"], project, expected=7)
            record = str(len(capture.records) - 1)
            self.assertEqual((capture.directory / (record + ".stderr")).read_bytes().count(canary.encode()), 2)
            self.assertNotIn("[remote", (project / ".git/config").read_text())
            with self.assertRaises(AssertionError):
                subject.acquire(capture, seed, root / "bad", "main")
            with self.assertRaises(AssertionError):
                subject.acquire(capture, seed, root / "missing", "0" * 40)

    def test_seal_refuses_wrong_recipient_and_preexisting_upload(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            capture = subject.Capture(root / "capture")
            with self.assertRaises(AssertionError):
                subject.seal(capture, root, "wrong-recipient", {})
            (root / "upload").mkdir()
            with self.assertRaises(FileExistsError), patch.object(subject, "install_age") as download:
                subject.seal(capture, root, subject.RECIPIENT, {})
            download.assert_not_called()

    def test_project_environment_omits_output_channels_and_credentials(self):
        with patch.dict(os.environ, {"SOURCE_READ_01": "sensitive", "GITHUB_ENV": "channel", "NODE_OPTIONS": "preload"}):
            env = subject.clean_environment()
        self.assertNotIn("SOURCE_READ_01", env)
        self.assertNotIn("GITHUB_ENV", env)
        self.assertNotIn("NODE_OPTIONS", env)

    def test_cleanup_removes_windows_read_only_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            tree = Path(temporary) / "tree"
            tree.mkdir()
            file = tree / "object"
            file.write_bytes(b"fixture")
            file.chmod(stat.S_IREAD)
            subject.remove_tree(tree)
            self.assertFalse(tree.exists())

    def test_source_mode_refuses_branch_pr_or_debug_before_access(self):
        base = {"VALIDATION_MODE": "source", "GITHUB_REPOSITORY": "keeldock-platform/platform-ci",
                "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF": "refs/heads/experiment",
                "GITHUB_REF_TYPE": "branch", "GITHUB_RUN_ATTEMPT": "1"}
        for update in ({}, {"GITHUB_EVENT_NAME": "pull_request"}, {"RUNNER_DEBUG": "1"}):
            with patch.dict(os.environ, dict(base, **update), clear=True):
                with self.assertRaises(AssertionError), patch.object(subject, "SourceLease") as acquisition:
                    subject.execute()
                acquisition.assert_not_called()

    def test_output_budget_and_timeout_remain_failures(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            capture = subject.Capture(root / "capture")
            with patch.object(subject, "CAPTURE_LIMIT", 1024):
                with self.assertRaises(AssertionError):
                    capture.run([sys.executable, "-c", "print('x' * 2048)"], root)
            self.assertEqual(capture.records[-1]["cause"], "output_limit")
            with self.assertRaises(AssertionError):
                capture.run([sys.executable, "-c", "import time; time.sleep(30)"], root, timeout=0.1)
            self.assertEqual(capture.records[-1]["cause"], "timeout")

    def test_launch_failure_does_not_block_subsequent_capture_or_sealing(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            capture = subject.Capture(root / "capture")
            with self.assertRaises(OSError):
                capture.run([str(root / "absent-executable")], root)
            self.assertEqual(capture.records[0]["cause"], "launch")
            self.assertIsNone(capture.records[0]["exit"])
            self.assertIn(b"next", capture.run([sys.executable, "-c", "print('next')"], root))
            self.assertEqual(capture.records[1]["exit"], 0)

    def test_unreviewed_acquisition_fixture_cannot_be_rewritten(self):
        with self.assertRaises(AssertionError):
            subject.portable_acquisition_fixture(b"unreviewed upstream test")


class WindowsConfirmationTests(unittest.TestCase):
    def make_job(self, result):
        ownership = subject.process_ownership
        events = []
        class Process:
            returncode = None
            waits = 0
            _handle = type("Handle", (), {"Close": lambda unused: events.append("reap-close")})()
            def wait(self, timeout):
                self.waits += 1
                self.returncode = 0
                return 0
            def poll(self):
                return self.returncode
        class API:
            terminated = False
            def QueryInformationJobObject(self, job, kind, buffer, size, unused):
                if kind == 3:
                    pids = [] if self.terminated else [101, 102]
                    header = ctypes.cast(buffer, ctypes.POINTER(ownership.DWORD))
                    header[0] = header[1] = len(pids)
                    values = (ownership.SIZE * len(pids)).from_address(ctypes.cast(buffer, ctypes.c_void_p).value + 8)
                    for index, pid in enumerate(pids):
                        values[index] = pid
                else:
                    ctypes.cast(buffer, ctypes.POINTER(ownership.Accounting)).contents.active = 0
                return True
            def OpenProcess(self, access, inherit, pid):
                events.append(("open", pid))
                return pid + 1000
            def TerminateJobObject(self, job, code):
                events.append("terminate")
                self.terminated = True
                return True
            def WaitForSingleObject(self, handle, milliseconds):
                self.assert_bound(milliseconds)
                events.append(("wait", handle))
                return result
            def assert_bound(self, milliseconds):
                if not 0 < milliseconds <= 5000:
                    raise AssertionError("unbounded process wait")
            def CloseHandle(self, handle):
                events.append(("close", handle))
                return True
        job = object.__new__(ownership.WindowsJob)
        job.api, job.job, job.process = API(), 1, Process()
        job.process_handles, job.unopened, job.process_handle_closed = {}, set(), False
        return job, events

    def test_zero_active_count_still_waits_retained_handles_and_reaps_popen(self):
        job, events = self.make_job(0)
        try:
            job.terminate()
            self.assertEqual(events[:3], [("open", 101), ("open", 102), "terminate"])
            self.assertEqual([e for e in events if isinstance(e, tuple) and e[0] == "wait"], [("wait", 1101), ("wait", 1102)])
            self.assertEqual(job.process.waits, 1)
            self.assertTrue(job.process_handle_closed)
        finally:
            job.close()
        self.assertEqual(job.process_handles, {})

    def test_zero_active_count_cannot_admit_unsignalled_process(self):
        job, events = self.make_job(258)  # WAIT_TIMEOUT despite accounting count zero
        try:
            with self.assertRaises(subject.process_ownership.OwnershipError):
                job.terminate()
            self.assertEqual(job.process.waits, 0)
            self.assertIn(("wait", 1101), events)
        finally:
            job.close()


if __name__ == "__main__":
    unittest.main()
