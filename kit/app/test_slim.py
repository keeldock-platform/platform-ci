"""Focused tests for every custom piece remaining in slimmed kit/app (zero Cargo)."""
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import types
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import acquire
import guard
import madeup
import runner
import seal
import why


class SlimTests(unittest.TestCase):
    def test_guard_rules_and_gates(self):
        with patch.dict(os.environ, {"RUNNER_DEBUG": "true"}, clear=True):
            with self.assertRaises(guard.Refused) as ctx:
                guard.guard("made-up", "linux")
            self.assertEqual(ctx.exception.rule, 4)
        with patch.dict(os.environ, {"GITHUB_ACTIONS": "true", "KD_AGE": "/tmp/age"}, clear=True):
            with self.assertRaises(guard.Refused) as ctx:
                guard.guard("made-up", "linux")
            self.assertEqual(ctx.exception.rule, 7)
        with self.assertRaises(guard.Refused) as ctx:
            guard.guard("made-up", "linux", ("refused-policy",))
        self.assertEqual(ctx.exception.rule, 4)
        for sys_name in ("ios", "android"):
            with patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}, clear=True):
                with self.assertRaises(guard.Refused) as ctx:
                    guard.guard("private", sys_name)
                self.assertEqual(ctx.exception.rule, 9)
        base_priv = {
            "GITHUB_ACTIONS": "true", "APP_SOURCE_RISK_ACCEPTED": "accepted-v1", "APP_PUBLIC_PROOF": "reviewed-v1",
            "GITHUB_ACTOR_ID": str(guard.OWNER_ID), "GITHUB_TRIGGERING_ACTOR": "Moh-Bakr",
            "GITHUB_REPOSITORY": guard.REPOSITORY, "GITHUB_REF": "refs/heads/main", "GITHUB_EVENT_NAME": "workflow_dispatch",
        }
        fake_resp = lambda data: io.BytesIO(json.dumps(data).encode())
        with patch.dict(os.environ, base_priv, clear=True), patch.object(guard.urllib.request, "urlopen", return_value=fake_resp({"id": guard.OWNER_ID})):
            guard.guard("private", "linux")
        for key, bad, rule in (
            ("APP_SOURCE_RISK_ACCEPTED", "", 11), ("APP_PUBLIC_PROOF", "", 11),
            ("GITHUB_ACTOR_ID", "999", 10), ("GITHUB_REPOSITORY", "other/repo", 1),
            ("GITHUB_REF", "refs/heads/exp", 2), ("GITHUB_EVENT_NAME", "push", 3),
        ):
            env = dict(base_priv, **{key: bad})
            with patch.dict(os.environ, env, clear=True), patch.object(guard.urllib.request, "urlopen", return_value=fake_resp({"id": guard.OWNER_ID})):
                with self.assertRaises(guard.Refused) as ctx:
                    guard.guard("private", "linux")
                self.assertEqual(ctx.exception.rule, rule)

    def test_public_vocabulary_and_summary_receipt(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            sum_file = d / "summary"
            with patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(sum_file)}, clear=True):
                line = seal.say(stage="report", ran="a01", not_run="a02", failed=0)
                seal.summary([line.strip()], d / "diag")
            self.assertIn("ran=a01 not_run=a02", sum_file.read_text())
            self.assertEqual((d / "diag/summary-status.txt").read_text().strip(), "written")
            for bad in ({"code": "NOT-A-CODE"}, {"class": "BAD"}, {"ran": "secret_crate"}, {"text": "zzmarker/path.rs"}):
                with self.assertRaises(ValueError):
                    seal.say(**bad)

    def test_acquire_map_retry_and_handoff(self):
        good_map = json.dumps({
            "schema_version": 1, "concern": "core", "root": "c",
            "sources": [{"alias": "c", "owner": "org", "repository": "repo", "repository_id": 42, "secret_slot": "SOURCE_READ_01"}],
        })
        self.assertEqual(acquire.read_map(good_map)["id"], 42)
        dup_map = json.dumps({
            "schema_version": 1, "concern": "core", "root": "c",
            "sources": [
                {"alias": "c", "owner": "org", "repository": "r1", "repository_id": 1, "secret_slot": "SOURCE_READ_01"},
                {"alias": "c", "owner": "org", "repository": "r2", "repository_id": 2, "secret_slot": "SOURCE_READ_01"},
            ],
        })
        with self.assertRaises(ValueError):
            acquire.read_map(dup_map)
        resp = lambda n, ids: types.SimpleNamespace(stdout=json.dumps([{"total_count": n, "artifacts": [{"id": i} for i in ids]}]).encode())
        with tempfile.TemporaryDirectory() as td, patch.dict(os.environ, {"GITHUB_RUN_ID": "1", "ACTIONS_READ_TOKEN": "t"}, clear=True), patch.object(acquire.time, "sleep"):
            with patch.object(acquire.subprocess, "run", side_effect=[resp(2, [1]), resp(2, [1, 2])]) as mock_run:
                self.assertEqual(len(acquire.artifacts(Path(td))), 2)
                self.assertEqual(mock_run.call_count, 2)
            with patch.object(acquire.subprocess, "run", return_value=resp(2, [1])):
                with self.assertRaises(ValueError):
                    acquire.artifacts(Path(td))

    def test_madeup_lf_binding_and_two_area_selection(self):
        real_wt = Path.write_text

        def with_nl(nl):
            def writer(path, data, encoding=None, errors=None, newline=None):
                return real_wt(path, data, encoding=encoding or "utf-8", errors=errors, newline=nl if newline is None else newline)
            return writer

        for faults in ((), ("compile",), ("case-clean",), ("case-missing",), ("case-listed-failure",), ("case-unlisted-failure",)):
            with tempfile.TemporaryDirectory() as d1, tempfile.TemporaryDirectory() as d2:
                with patch.object(Path, "write_text", with_nl("\n")):
                    _, lf = madeup.build(Path(d1), faults)
                with patch.object(Path, "write_text", with_nl("\r\n")):
                    _, crlf = madeup.build(Path(d2), faults)
                self.assertEqual(lf, crlf)

        with tempfile.TemporaryDirectory() as td:
            st = Path(td)
            _, _ = madeup.build(st, ("case-clean",))
            roots = {"core": st / "made-up/core", "tools": st / "made-up/tools"}
            areas = runner.load_areas(roots)
            self.assertEqual(sorted(areas), ["a01", "a02", "a03"])
            meta_core = {"packages": [{"name": "zzmarker-alpha", "manifest_path": str(roots["core"] / "alpha/Cargo.toml")},
                                      {"name": "zzmarker-beta", "manifest_path": str(roots["core"] / "beta/Cargo.toml")}]}
            meta_tools = {"packages": [{"name": "zzmarker-shared", "manifest_path": str(roots["tools"] / "shared/Cargo.toml")}]}
            with patch.object(runner.subprocess, "run", side_effect=[
                types.SimpleNamespace(returncode=0, stdout=json.dumps(meta_core), stderr=""),
                types.SimpleNamespace(returncode=0, stdout=json.dumps(meta_tools), stderr=""),
            ]):
                _, pkg_dirs = runner.check_coverage(roots, areas, {})
            meta_extra = {"packages": meta_core["packages"] + [{"name": "zzmarker-orphan", "manifest_path": str(roots["core"] / "orphan/Cargo.toml")}]}
            with patch.object(runner.subprocess, "run", side_effect=[
                types.SimpleNamespace(returncode=0, stdout=json.dumps(meta_extra), stderr=""),
                types.SimpleNamespace(returncode=0, stdout=json.dumps(meta_tools), stderr=""),
            ]):
                with self.assertRaisesRegex(LookupError, "uncovered packages"):
                    runner.check_coverage(roots, areas, {})
            ran, not_run, _ = runner.select("areas", ["a01"], "linux", areas, pkg_dirs, roots)
            self.assertEqual((ran, not_run), (["a01"], ["a02", "a03"]))
            ran_c, _, expr_c = runner.select("changed", [], "linux", areas, pkg_dirs, roots, ["alpha/src/lib.rs"])
            self.assertEqual((ran_c, expr_c), (["a01"], "rdeps(zzmarker-alpha)"))
            ran_k, _, expr_k = runner.select("changed", [], "linux", areas, pkg_dirs, roots, ["shared/src/lib.rs"])
            self.assertEqual((ran_k, expr_k), (["a03"], "rdeps(zzmarker-shared)"))
            ran_s, not_run_s, expr_s = runner.select("changed", [], "linux", areas, pkg_dirs, roots, ["Cargo.lock"])
            self.assertEqual((ran_s, not_run_s, expr_s), (["a01", "a02", "a03"], [], "all"))

    def test_timeout_seals_envelope_and_why_opens_it(self):
        age = shutil.which("age")
        kg = shutil.which("age-keygen")
        if not age or not kg:
            self.skipTest("age required")
        with tempfile.TemporaryDirectory() as td:
            st = Path(td)
            key = st / "k.txt"
            subprocess.run([kg, "-o", str(key)], check=True, capture_output=True)
            pub = subprocess.check_output([kg, "-y", str(key)], text=True).strip()
            _, cause = seal.run([sys.executable, "-c", "import time; time.sleep(30)"], st, seal.env(st), 1.0, st / "o", st / "e")
            self.assertEqual(cause, "timeout")
            diag = st / "diag"
            seal.summary(["app-ci stage=report ran=a01 not_run=a02 failed=1 code=TEST-TIMEOUT class=APP"], diag)
            with patch.dict(os.environ, {"KD_AGE": age, "KD_TEST_RECIPIENT": pub}):
                sealed = seal.seal(st, diag, {"system": "linux", "ran": [{"id": "a01", "label": "area-a", "status": "timeout"}], "not_run": [{"id": "a02", "label": "area-b", "status": "not-run"}], "errors": [{"code": "TEST-TIMEOUT"}]})
            rec = why.open_envelope(sealed, st / "open", key)
            self.assertTrue(rec["summary_ok"])
            text = why.format_record(rec, st / "open")
            self.assertIn("TEST-TIMEOUT", text)
            self.assertIn("not-run a02", text)

    def test_workflows_preserve_security_boundary(self):
        root = Path(__file__).resolve().parents[2]
        for wf in ("app-linux.yml", "app-windows.yml", "app-macos.yml"):
            text = (root / ".github/workflows" / wf).read_text()
            self.assertIn("permissions: {}", text)
            self.assertIn("cache-mode: none", text)
            self.assertIn("guard.py", text)
            self.assertIn("KD_TEST_TIMEOUT_SECONDS: '3000'", text)
            self.assertIn("timeout-minutes: 60", text)
            self.assertNotIn("dtolnay/rust-toolchain", text)
            build_part = text.split("slot 1")[1]
            self.assertNotIn("secrets.", build_part)
            self.assertNotIn("environment:", build_part)


if __name__ == "__main__":
    unittest.main()
