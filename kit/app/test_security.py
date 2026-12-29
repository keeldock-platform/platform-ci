"""Source-free regressions for the current entry points and their trust boundary."""
import contextlib
import errno
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import capture
import dry_run
import fetch
import plan
import public
import run
import why
import tools_transfer

ROOT = Path(__file__).resolve().parents[2]


class Boundary(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.state = Path(self.temp.name)

    def test_owner_and_triggering_numeric_ids_on_rerun(self):
        env = dict(GITHUB_ACTIONS="true", GITHUB_ACTOR_ID="36836206", GITHUB_TRIGGERING_ACTOR="owner",
                   GITHUB_REPOSITORY=public.REPOSITORY, GITHUB_REF="refs/heads/main",
                   GITHUB_EVENT_NAME="workflow_dispatch", APP_SOURCE_RISK_ACCEPTED="accepted-v1",
                   APP_PUBLIC_PROOF="reviewed-v1", GITHUB_RUN_ATTEMPT="2")
        for actor, trigger, accepted in (("36836206", 36836206, True), ("7", 36836206, False),
                                         ("36836206", 7, False), ("", 36836206, False)):
            with self.subTest(actor=actor, triggering=trigger), patch.dict(os.environ, dict(env, GITHUB_ACTOR_ID=actor), clear=True), patch.object(run.urllib.request, "urlopen", return_value=contextlib.closing(io.BytesIO(json.dumps(dict(id=trigger)).encode()))):
                if accepted:
                    run.guard("private", "linux", [])
                else:
                    with self.assertRaises(public.Refused):
                        run.guard("private", "linux", [])
        for missing in ("APP_SOURCE_RISK_ACCEPTED", "APP_PUBLIC_PROOF"):
            test_env = dict(env)
            del test_env[missing]
            with patch.dict(os.environ, test_env, clear=True), self.assertRaises(public.Refused):
                run.guard("private", "linux", [])

    def test_repository_branch_event_and_debug_are_still_guarded(self):
        env = dict(GITHUB_ACTIONS="true", GITHUB_ACTOR_ID="36836206", GITHUB_TRIGGERING_ACTOR="owner",
                   GITHUB_REPOSITORY=public.REPOSITORY, GITHUB_REF="refs/heads/main",
                   GITHUB_EVENT_NAME="workflow_dispatch", APP_SOURCE_RISK_ACCEPTED="accepted-v1",
                   APP_PUBLIC_PROOF="reviewed-v1")
        for key, value in (("GITHUB_REPOSITORY", "other/repo"), ("GITHUB_REF", "refs/heads/other"),
                           ("GITHUB_EVENT_NAME", "pull_request"), ("RUNNER_DEBUG", "true")):
            with self.subTest(key=key), patch.dict(os.environ, dict(env, **{key: value}), clear=True), patch.object(run.urllib.request, "urlopen", return_value=contextlib.closing(io.BytesIO(b'{"id":36836206}'))):
                with self.assertRaises(public.Refused):
                    run.guard("private", "linux", [])

    def test_source_secrets_disposed_after_fetch_failure(self):
        job = run.Job(self.state, "fetch")
        env = dict(KD_SYSTEM="linux", KD_SOURCE="private", SOURCE_MAP="canary", SOURCE_READ_01="canary",
                   CORE_SHA="a" * 40, TOOLS_SHA="b" * 40, APP_TOOLS_TRANSFER="true")
        with patch.dict(os.environ, env, clear=True), patch.object(run, "guard"), patch.object(capture, "reserve"), patch.object(fetch, "read_map", return_value={"core": {}, "tools": {}}), patch.object(tools_transfer, "receive", side_effect=fetch.FetchFailed("planted")), patch.object(job, "problem"), patch.object(run.traceback, "print_exc"):
            self.assertEqual(run.stage_fetch(job), 1)
            self.assertFalse(any(k.startswith("SOURCE_") for k in os.environ))

    def test_missing_alias_rejected_before_fetch(self):
        job = run.Job(self.state, "fetch")
        with patch.dict(os.environ, dict(KD_SYSTEM="linux", KD_SOURCE="private", CORE_SHA="a" * 40), clear=True), patch.object(run, "guard"), patch.object(capture, "reserve"), patch.object(fetch, "read_map", return_value={"core": {}}), patch.object(fetch.Fetcher, "root") as root:
            with self.assertRaises(public.Refused):
                run.stage_fetch(job)
            root.assert_not_called()

    def test_invalid_empty_unknown_selection(self):
        found = [dict(id="u0001")]
        for part, of, ids in ((0, 1, []), (2, 1, []), (1, 0, []), (1, 1, ["u9999"]), (1, 2, ["u0001"])):
            with self.subTest(part=part, of=of), self.assertRaises(public.Refused):
                plan.selection(found, part, of, ids)
        with self.assertRaises(public.Refused):
            plan.selection([], 1, 1, [])

    def test_unresolved_metadata_never_assigns_shifted_ids(self):
        job = run.Job(self.state, "prepare")
        job.save("config", dict(roots=dict(core=str(self.state)), system="linux"))
        failed = type("Result", (), dict(ok=False, text=lambda self: "bad metadata"))()
        good = type("Result", (), dict(ok=True))()
        with patch.object(plan, "workspaces", return_value=[".", "ui"]), patch.object(job.capture, "run", side_effect=[good, failed, good, failed]), patch.object(job, "problem"), patch.object(plan, "number") as number:
            with self.assertRaises(public.Refused):
                run.stage_prepare(job)
            number.assert_not_called()
        self.assertEqual(len(job.load("unresolved")), 2)
        self.assertIsNone(job.load("plan"))

    def test_overflow_keeps_tail_and_fails_closed(self):
        with patch.object(capture, "OUTPUT_LIMIT", 65536):
            result = capture.Capture(self.state).run([sys.executable, "-c", "import sys;sys.stdout.write('x'*200000+'TAIL')"], self.state, capture.environment(self.state), 10)
        self.assertFalse(result.ok)
        self.assertEqual(result.record["cause"], "capture-limit")
        self.assertTrue(result.out.read_bytes().endswith(b"TAIL"))
        self.assertLessEqual(result.out.stat().st_size, 65536)

    def test_drainer_full_disk_is_reported(self):
        class Full:
            def write(self, chunk):
                raise OSError(errno.ENOSPC, "No space left on device")
        import process_ownership
        owned = process_ownership.start([sys.executable, "-c", "print('data')"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(capture._wait(owned, Full(), io.BytesIO(), 10), "disk-full")

    def test_sealing_releases_reserve_before_copy_and_has_minimal_env(self):
        job = run.Job(self.state, "batch")
        (self.state / "reserve").write_bytes(b"reserve")
        (self.state / "driver.log").write_bytes(b"tail")
        def sealed(state, directory, record, seq):
            self.assertFalse((state / "reserve").exists())
            self.assertEqual((directory / "driver.log").read_bytes(), b"tail")
        with patch.object(capture, "seal", side_effect=sealed):
            job.seal()
        with patch.dict(os.environ, dict(SOURCE_READ_01="canary", ACTIONS_RUNTIME_TOKEN="canary", GITHUB_OUTPUT="canary")):
            env = capture.environment(self.state)
            self.assertFalse(any("canary" == v for v in env.values()))

    def test_sealing_child_disk_full_is_not_generic_failure(self):
        stage = self.state / "stage"
        stage.mkdir()
        (stage / "output").write_bytes(b"data")
        failed = subprocess.CompletedProcess([], 1, stdout=b"", stderr=b"No space left on device")
        with patch.object(capture, "install_age", return_value=Path("unused-age")), patch.object(capture.subprocess, "run", return_value=failed):
            with self.assertRaises(OSError) as raised:
                capture.seal(self.state, stage, {}, 0)
            self.assertEqual(raised.exception.errno, errno.ENOSPC)

    def test_prior_disk_fault_survives_retry(self):
        job = run.Job(self.state, "batch")
        job.save("codes", ["DISK-FULL"])
        job.save("config", dict(started=__import__("time").time(), budget=60, faults=[]))
        program = dict(id="u0001", alias="core", folder=".", kind="test", excluded="")
        job.save("share", [program])
        def batch_run(batch):
            batch.done["u0001"] = dict(status="failed", code="DISK-FULL")
        with patch.object(run, "free_bytes", return_value=run.LOW_BYTES * 2), patch.object(run.Batch, "run", batch_run), patch.object(public, "say"):
            run.one_batch(job)
        self.assertIn("DISK-FULL", job.load("codes"))

    def test_every_batch_has_independent_upload_boundary(self):
        text = (ROOT / "kit/app/all/action.yml").read_text()
        batches = re.findall(r"- name: Batch (\d+)\n", text)
        self.assertEqual([int(n) for n in batches], list(range(1, plan.MAX_BATCHES + 1)))
        self.assertNotIn("stage: rest", text)
        step = (ROOT / "kit/app/step/action.yml").read_text()
        self.assertIn("if: always()", step)
        self.assertIn("/*.age", step)

    def test_public_vocabulary_and_all_leak_controls(self):
        for value in ("simple", "source/path.rs", "successful_test", "zzmarker"):
            self.assertIn("rule=8", public.line(dict(code=value)))
            record = dict(names=[dict(package="simple", target="target")], commands=[dict(cwd="source/path.rs")], results=[dict(tests=["successful_test"])])
            self.assertIn("LEAK ALARM", why.leak_alarm([record], value, ["zzmarker"]))
        (self.state / "junit-000.xml").write_text('<testsuites><testsuite><testcase name="ordinary"/></testsuite></testsuites>')
        self.assertIn("LEAK ALARM", why.leak_alarm([dict(names=[], results=[], folder=str(self.state))], "ordinary"))
        for channel in ("log", "summary", "annotation", "artifact", "cache", "upload-failure"):
            target = self.state / channel
            target.write_bytes(dry_run.MARKER)
            self.assertEqual(dry_run.public_leaks(self.state, [target]), [channel])

    def test_workflows_preserve_source_boundary(self):
        for file in (ROOT / ".github/workflows").glob("app-*.yml"):
            text = file.read_text()
            self.assertNotIn("pull_request", text)
            self.assertNotIn("schedule:", text)
            self.assertIn("workflow_dispatch:", text)
            self.assertIn("persist-credentials: false", text)
            self.assertIn("cache-mode: none", text)
            if file.stem not in ("app-ios", "app-android"):
                self.assertIn("source-read-core", text)
            self.assertIn("vars.APP_SOURCE_RISK_ACCEPTED", text)
            self.assertNotIn("setup-java", text)
            for action in re.findall(r"uses: (\S+)", text):
                self.assertTrue(action.startswith("$/") or re.search(r"@[0-9a-f]{40}$", action))
        self.assertNotIn("apt-get", (ROOT / "kit/app/setup/action.yml").read_text())


if __name__ == "__main__":
    unittest.main()
