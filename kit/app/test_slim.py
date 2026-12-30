"""Focused regression tests for every custom boundary in slimmed kit/app (zero Cargo)."""
import hashlib
import io
import json
import os
import shutil
import signal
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
    def _age_pair(self, directory):
        age, kg = shutil.which("age"), shutil.which("age-keygen")
        if not age or not kg:
            self.skipTest("age required")
        key = Path(directory) / "diag.key"
        subprocess.run([kg, "-o", str(key)], check=True, capture_output=True)
        pub = subprocess.check_output([kg, "-y", str(key)], text=True).strip()
        return age, key, pub

    def test_guard_rules_and_debug_handling(self):
        with patch.dict(os.environ, {"RUNNER_DEBUG": "true"}, clear=True):
            with self.assertRaises(guard.Refused) as ctx:
                guard.guard("made-up", "linux")
            self.assertEqual(ctx.exception.rule, 4)
        # KD_DEBUG enables full backtrace in private env instead of refusing the run.
        with patch.dict(os.environ, {"KD_DEBUG": "true"}, clear=True):
            guard.guard("made-up", "linux")
            with tempfile.TemporaryDirectory() as td:
                self.assertEqual(seal.env(td)["RUST_BACKTRACE"], "full")
        with patch.dict(os.environ, {"GITHUB_ACTIONS": "true", "KD_AGE": "/tmp/age"}, clear=True):
            with self.assertRaises(guard.Refused) as ctx:
                guard.guard("made-up", "linux")
            self.assertEqual(ctx.exception.rule, 7)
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
        resp = lambda data: io.BytesIO(json.dumps(data).encode())
        with patch.dict(os.environ, base_priv, clear=True), patch.object(guard.urllib.request, "urlopen", return_value=resp({"id": guard.OWNER_ID})):
            guard.guard("private", "linux")
        for key, bad, rule in (
            ("APP_SOURCE_RISK_ACCEPTED", "", 11), ("APP_PUBLIC_PROOF", "", 11),
            ("GITHUB_ACTOR_ID", "999", 10), ("GITHUB_REPOSITORY", "other/repo", 1),
            ("GITHUB_REF", "refs/heads/exp", 2), ("GITHUB_EVENT_NAME", "push", 3),
        ):
            with patch.dict(os.environ, dict(base_priv, **{key: bad}), clear=True), patch.object(guard.urllib.request, "urlopen", return_value=resp({"id": guard.OWNER_ID})):
                with self.assertRaises(guard.Refused) as ctx:
                    guard.guard("private", "linux")
                self.assertEqual(ctx.exception.rule, rule)

    def test_point1_closed_vocabulary_summary_seal_safe_and_leak_alarm(self):
        # Arbitrary keys/values and empty area lists fall back to rule 8 (never leak or raise).
        for bad in (
            dict(stage="report", pkg="zzmarker-alpha"),
            dict(stage="report", ran=""),
            dict(stage="report", ran=",,,"),
            dict(stage="report", ran="secret_crate"),
            dict(code="NOT-A-CODE"),
        ):
            self.assertEqual(guard.line(bad), "app-ci code=POLICY-REFUSED class=CI rule=8")
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            sum_file = d / "summary"
            with patch.dict(os.environ, {"GITHUB_ACTIONS": "true"}, clear=True):
                with self.assertRaises(RuntimeError):
                    seal.summary([dict(stage="report", ran="a01", not_run="a02", failed=0)], d / "diag1")
            sum_file.write_text("existing")
            with patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(sum_file)}, clear=True):
                with self.assertRaises(RuntimeError):
                    seal.summary([dict(stage="report", ran="a01", not_run="a02", failed=0)], d / "diag2")
            sum_file.unlink()
            with patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(sum_file)}, clear=True):
                digest = seal.summary([dict(stage="report", ran="a01", not_run="a02", failed=0)], d / "diag3")
            rec = dict(summary_sha256=digest, ran=[dict(id="a01", label="zzmarker-area-a", status="passed")])
            self.assertTrue(why.verify_summary(rec, d / "diag3"))
            self.assertTrue(sum_file.read_text().startswith("    app-ci "))
            # Tampered summary fails verification.
            (d / "diag3/summary.txt").write_bytes(b"    app-ci pkg=zzmarker\n")
            with self.assertRaises(ValueError):
                why.verify_summary(rec, d / "diag3")
            # Leak alarm catches private label in public text.
            self.assertEqual(why.leak_alarm([rec], "log mentions zzmarker-area-a"), ["zzmarker-area-a"])
            self.assertEqual(why.leak_alarm([rec], "log mentions a01 only"), [])
            # seal_safe emits SEAL-FAILED code instead of raising silently.
            out_buf = []
            with patch.object(seal, "seal", side_effect=RuntimeError("boom")), patch.object(seal, "say", side_effect=lambda **kw: out_buf.append(kw)):
                self.assertIsNone(seal.seal_safe(d, d / "diag3", rec))
            self.assertEqual(out_buf[0]["code"], "SEAL-FAILED")
        # redirect() stays idempotent.
        old_fd = seal._OUT_FD
        try:
            seal._OUT_FD = 999
            with tempfile.TemporaryDirectory() as td, patch("os.dup2"), patch("os.close"), patch("os.open", return_value=10):
                seal.redirect(Path(td) / "a.log")
                self.assertEqual(seal._OUT_FD, 999)
        finally:
            seal._OUT_FD = old_fd

    def test_point2_mint_permissions_map_git_and_receive_checks(self):
        # read_map rejects bool schema_version, negative id, duplicate JSON keys, bad slot, bad branch.
        valid = json.dumps({
            "schema_version": 1, "concern": "core", "root": "core",
            "sources": [{"alias": "core", "owner": "org", "repository": "repo", "repository_id": 42, "branch": "main", "secret_slot": "SOURCE_READ_01"}],
        })
        self.assertEqual(acquire.read_map(valid)["id"], 42)
        for bad in (
            valid.replace(": 1,", ": true,"),
            valid.replace(": 42,", ": -5,"),
            valid.replace('"SOURCE_READ_01"', '"EVIL"'),
            valid.replace('"main"', '"../bad"'),
            '{"schema_version":1,"schema_version":1,"concern":"core","root":"core","sources":[]}',
        ):
            with self.assertRaises(ValueError):
                acquire.read_map(bad)
        # mint() rejects overly broad permissions and revokes the issued token.
        calls = []

        def fake_api(path, token, method="GET", body=None):
            calls.append((method, path))
            if path.startswith("/app/installations/123/access_tokens"):
                return {"token": "tok", "permissions": {"contents": "write", "administration": "write"}}
            if path.startswith("/app/installations/123"):
                return {"id": 123, "account": {"login": "org"}}
            if path.startswith("/installation/repositories"):
                return {"total_count": 1, "repositories": [{"id": acquire.TOOLS_ID, "full_name": "org/t", "fork": False}]}
            return None

        fake_donor = types.SimpleNamespace(_app_key_pem=lambda _: "PEM")
        env = {"SOURCE_READER_PRIVATE_KEY": "k", "SOURCE_READER_CLIENT_ID": "Iv1.abc", "SOURCE_READER_INSTALLATION_ID": "123", "SOURCE_REPOSITORY_OWNER": "org"}
        with patch.dict(os.environ, env, clear=True), patch.dict(sys.modules, {"linux_source_build": fake_donor}), patch.object(acquire, "api", side_effect=fake_api), patch("os.memfd_create", return_value=7, create=True), patch("os.MFD_CLOEXEC", 1, create=True), patch("os.write"), patch("os.lseek"), patch("os.close"), patch.object(acquire.subprocess, "run", return_value=types.SimpleNamespace(stdout=b"sig")):
            with self.assertRaisesRegex(ValueError, "permissions"):
                acquire.mint()
        self.assertIn(("DELETE", "/installation/token"), calls)
        # git() enforces --template and core.hooksPath.
        seen = []
        with tempfile.TemporaryDirectory() as td, patch.object(acquire.subprocess, "run", side_effect=lambda cmd, **kw: (seen.append(cmd), types.SimpleNamespace(returncode=0, stdout=b""))[1]):
            acquire.git(Path(td), td, "init", "--quiet", ".")
        self.assertTrue(any(str(a).startswith("--template=") for a in seen[0]))
        self.assertTrue(any(str(a).startswith("core.hooksPath=") for a in seen[0]))
        # receive() rejects non-regular tar member and id <= 0.
        with tempfile.TemporaryDirectory() as td:
            st = Path(td)
            age, key, pub = self._age_pair(st)
            peer = st / "app-peer"
            peer.mkdir()
            (peer / "receiver.key").write_bytes(key.read_bytes())
            tar_p = st / "bad.tar"
            with tarfile.open(tar_p, "w") as t:
                info = tarfile.TarInfo("source.bundle")
                info.type = tarfile.SYMTYPE
                info.linkname = "/etc/passwd"
                t.addfile(info)
                data = json.dumps({"alias": "tools", "sha": "a" * 40, "id": 0, "url": "https://github.com/o/r", "bundle_sha256": "0" * 64, "GITHUB_RUN_ID": "1", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_SHA": "b" * 40}).encode()
                mi = tarfile.TarInfo("manifest.json")
                mi.size = len(data)
                t.addfile(mi, io.BytesIO(data))
            age_p = st / "bad.age"
            subprocess.run([age, "--encrypt", "--recipient", pub, "--output", str(age_p), str(tar_p)], check=True)
            (st / "rx").mkdir()
            with patch.dict(os.environ, {"RUNNER_TEMP": str(st), "KD_AGE": age, "GITHUB_RUN_ID": "1", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_SHA": "b" * 40}, clear=True), patch.object(acquire, "wait_art", return_value=age_p.read_bytes()):
                with self.assertRaisesRegex(ValueError, "source archive"):
                    acquire.receive(st / "rx", "a" * 40, "made-up", "tools")

    def test_point4_runner_errors_areas_changed_failed_and_cases(self):
        # TEST-CRASHED classification.
        self.assertEqual(runner.classify("signal: 6, SIGABRT", "COMPILE"), "TEST-CRASHED")
        self.assertEqual(runner.classify("STATUS_ACCESS_VIOLATION", "TEST-FAILED"), "TEST-CRASHED")
        with tempfile.TemporaryDirectory() as td:
            st = Path(td)
            _, _ = madeup.build(st, ("case-clean",))
            roots = {"core": st / "made-up/core", "tools": st / "made-up/tools"}
            areas = runner.load_areas(roots)
            # Duplicate area id across repos refuses.
            (roots["tools"] / ".ci-areas.json").write_text(json.dumps({"schema": 1, "areas": {"a01": {"packages": ["zzmarker-shared"], "systems": ["linux"]}}}))
            with self.assertRaises(ValueError):
                runner.load_areas(roots)
            # Invalid case names (leading '-') refused.
            (roots["tools"] / ".ci-areas.json").write_text(json.dumps({"schema": 1, "areas": {"a03": {"packages": ["zzmarker-shared"], "systems": ["linux"], "cases": {"linux": [{"package": "zzmarker-shared", "kind": "lib", "target": "zzmarker_shared", "names": ["--help"]}]}}}}))
            with self.assertRaises(ValueError):
                runner.load_areas(roots)
            # Restore valid tools table and test unknown package + cross-repo rdeps().
            (roots["tools"] / ".ci-areas.json").write_text(json.dumps({"schema": 1, "areas": {"a03": {"packages": ["zzmarker-shared"], "systems": ["linux", "windows", "macos"]}}}))
            areas = runner.load_areas(roots)
            meta_core = {"packages": [
                {"name": "zzmarker-alpha", "manifest_path": str(roots["core"] / "alpha/Cargo.toml"), "dependencies": []},
                {"name": "zzmarker-pm", "manifest_path": str(roots["core"] / "pm/Cargo.toml"), "dependencies": []},
                {"name": "zzmarker-beta", "manifest_path": str(roots["core"] / "beta/Cargo.toml"), "dependencies": [{"name": "zzmarker-shared"}]},
            ]}
            meta_tools = {"packages": [{"name": "zzmarker-shared", "manifest_path": str(roots["tools"] / "shared/Cargo.toml"), "dependencies": []}]}
            with patch.object(runner.subprocess, "run", side_effect=[types.SimpleNamespace(returncode=0, stdout=json.dumps(meta_core), stderr=""), types.SimpleNamespace(returncode=0, stdout=json.dumps(meta_tools), stderr="")]):
                pkg_dirs, rdeps_map, _ = runner.check_coverage(roots, areas, {})
            # Cross-repo shared change expands to BOTH a03 (shared) and a02 (beta)!
            ran, not_run = runner.select("changed", [], "linux", areas, pkg_dirs, roots, rdeps_map, ["tools:shared/src/lib.rs"])
            self.assertEqual((ran, not_run), (["a02", "a03"], ["a01"]))
            # Crate Cargo.toml only runs that crate's area, not all!
            ran_c, not_run_c = runner.select("changed", [], "linux", areas, pkg_dirs, roots, rdeps_map, ["core:alpha/Cargo.toml"])
            self.assertEqual((ran_c, not_run_c), (["a01"], ["a02", "a03"]))
            # Root Cargo.lock runs all!
            ran_all, not_run_all = runner.select("changed", [], "linux", areas, pkg_dirs, roots, rdeps_map, ["core:Cargo.lock"])
            self.assertEqual((ran_all, not_run_all), (["a01", "a02", "a03"], []))
            # Mixed single-crate edit + subfolder config/Cargo.toml/Cargo.lock/unmatched file runs ALL!
            for mixed in (
                ["core:alpha/src/lib.rs", "core:sub/.cargo/config.toml"],
                ["core:alpha/src/lib.rs", "core:ui/Cargo.toml"],
                ["core:alpha/src/lib.rs", "core:alpha/sub/Cargo.toml"],
                ["core:alpha/src/lib.rs", "core:alpha/Cargo.lock"],
                ["core:alpha/src/lib.rs", "core:alpha/.config/nextest.toml"],
                ["core:alpha/src/lib.rs", "core:docs/note.md"],
            ):
                self.assertEqual(runner.select("changed", [], "linux", areas, pkg_dirs, roots, rdeps_map, mixed), (["a01", "a02", "a03"], []), mixed)
            # capture-limit with rc=0 MUST fail CAPTURE-INCOMPLETE.
            rec = dict(errors=[], cases=[])
            with patch.object(runner.seal, "run", return_value=(0, "capture-limit")):
                ec = runner._run_area("a01", areas["a01"], roots["core"], "all", "linux", {}, Path("cfg"), st / "t", 9e9, st, rec)
            self.assertEqual(ec, "CAPTURE-INCOMPLETE")
            # Skipped case in JUnit is recorded skipped (not passed) and fails red.
            junit = st / "t/nextest/ci/junit.xml"
            junit.parent.mkdir(parents=True, exist_ok=True)
            junit.write_text('<testsuites><testsuite name="s"><testcase name="t1"><skipped/></testcase></testsuite></testsuites>')
            rec2 = dict(cases=[])
            with self.assertRaises(LookupError):
                runner._verify_junit(junit, ["t1"], "a01", rec2)
            self.assertEqual(rec2["cases"][0]["status"], "skipped")
            # mode=cases targets exact binary (never passes --exact to harness=false).
            cmds = []
            with patch.object(runner.seal, "run", side_effect=lambda cmd, *a, **kw: (cmds.append(cmd), (0, ""))[1]):
                try:
                    runner._run_area("a01", areas["a01"], roots["core"], "cases", "linux", {}, Path("cfg"), st / "t", 9e9, st, dict(errors=[], cases=[]))
                except LookupError:
                    pass
            self.assertIn("--test", cmds[0])
            self.assertIn("zzmarker_case_list", cmds[0])

    def test_read_slim_2_notes_and_leading_dash_targets(self):
        # Leading '-' rejected in package and target names.
        for bad_pkg, bad_tgt in (("-pkg", "t"), ("pkg", "--help"), ("", "t"), ("pkg", "")):
            with self.assertRaises(ValueError):
                runner._validate_targets([{"package": bad_pkg, "kind": "test", "target": bad_tgt, "names": ["ok"]}])
        with tempfile.TemporaryDirectory() as td:
            st = Path(td)
            _, _ = madeup.build(st, ("case-clean",))
            roots = {"core": st / "made-up/core", "tools": st / "made-up/tools"}
            areas = runner.load_areas(roots)
            # Compile error (rc=101) with no junit.xml reports COMPILE, not CI-FAULT.
            rec = dict(errors=[], cases=[])
            (st / "a01-0.stdout").write_text("")
            (st / "a01-0.stderr").write_text("error[E0308]: mismatched types\n")
            with patch.object(runner.seal, "run", return_value=(101, "")):
                ec = runner._run_area("a01", areas["a01"], roots["core"], "cases", "linux", {}, Path("cfg"), st / "t", 9e9, st, rec)
            self.assertEqual(ec, "COMPILE")
            # mode=failed in made-up selects a01 with its target list.
            ran_f, not_run_f = runner.select("failed", [], "linux", areas, {}, roots, {})
            self.assertEqual((ran_f, not_run_f), (["a01"], ["a02", "a03"]))
            # Summary failure emits SEAL-FAILED and still seals diag.age (runner & acquire).
            order = []
            with patch.dict(os.environ, {"KD_STATE": str(st / "r"), "KD_SYSTEM": "linux", "KD_SOURCE": "made-up"}, clear=True), \
                 patch.object(runner.seal, "redirect"), \
                 patch.object(runner.seal, "reserve"), \
                 patch.object(runner.acquire, "receive", side_effect=RuntimeError("fetch")), \
                 patch.object(runner.seal, "summary", side_effect=RuntimeError("summary boom")), \
                 patch.object(runner.seal, "say", side_effect=lambda **kw: order.append(("say", kw.get("code")))), \
                 patch.object(runner.seal, "seal_safe", side_effect=lambda *a, **kw: order.append(("seal", True)) or Path("x")):
                self.assertEqual(runner.run_job(), 1)
            self.assertIn(("say", "SEAL-FAILED"), order)
            self.assertIn(("seal", True), order)
            # _ensure_toolchain runs BEFORE check_coverage.
            seq = []
            with patch.dict(os.environ, {"KD_STATE": str(st / "r2"), "KD_SYSTEM": "linux", "KD_SOURCE": "made-up", "KD_MODE": "all"}, clear=True), \
                 patch.object(runner.seal, "redirect"), \
                 patch.object(runner.seal, "reserve"), \
                 patch.object(runner.madeup, "build", return_value=({}, {"core": "a" * 40, "tools": "b" * 40})), \
                 patch.object(runner.acquire, "receive", side_effect=[(roots["core"], roots["core"], "https://github.com/o/c"), (roots["tools"], roots["tools"], "https://github.com/o/t")]), \
                 patch.object(runner, "_ensure_toolchain", side_effect=lambda *a: seq.append("toolchain")), \
                 patch.object(runner, "_fetch_deps", side_effect=lambda *a: seq.append("fetch")), \
                 patch.object(runner, "check_coverage", side_effect=lambda *a: (seq.append("coverage"), ({}, {}, {}))[1]), \
                 patch.object(runner, "select", return_value=([], [])), \
                 patch.object(runner.seal, "say"), \
                 patch.object(runner.seal, "summary", return_value="d"), \
                 patch.object(runner.seal, "seal_safe", return_value=Path("x")):
                runner.run_job()
            self.assertEqual(seq[:5], ["toolchain", "toolchain", "fetch", "fetch", "coverage"])
            # _fetch_deps classifies failures as DEPENDENCY-FETCH (not COMPILE/CI-FAULT).
            (st / "fetch-core.stdout").write_text("")
            (st / "fetch-core.stderr").write_text("failed to fetch\n")
            with patch.object(runner.seal, "run", return_value=(101, "")):
                with self.assertRaisesRegex(RuntimeError, "DEPENDENCY-FETCH"):
                    runner._fetch_deps(roots["core"], "core", {}, 9e9, st)
            # _discover_invocations uses nextest binaries-only output, keeps bin/proc-macro/default-feature targets, splits harness=false, and flags unexcepted missing targets.
            meta_alpha = {
                "manifest_path": str(roots["core"] / "alpha/Cargo.toml"),
                "targets": [
                    {"name": "zzmarker_alpha", "kind": ["lib"], "test": True},
                    {"name": "zzmarker-tool", "kind": ["bin"], "test": True},
                    {"name": "zzmarker_plain", "kind": ["test"], "test": True},
                    {"name": "zzmarker_reads", "kind": ["test"], "test": True},
                    {"name": "zzmarker_default_feat", "kind": ["test"], "test": True},
                    {"name": "zzmarker_implied_feat", "kind": ["test"], "test": True},
                    {"name": "zzmarker_needs_feature", "kind": ["test"], "test": True},
                ],
            }
            fake_bins = json.dumps({"rust-binaries": {
                "a": {"kind": "lib", "binary-name": "zzmarker_alpha"},
                "b": {"kind": "bin", "binary-name": "zzmarker-tool"},
                "c": {"kind": "test", "binary-name": "zzmarker_plain"},
                "d": {"kind": "test", "binary-name": "zzmarker_reads"},
                "e": {"kind": "test", "binary-name": "zzmarker_default_feat"},
                "f": {"kind": "test", "binary-name": "zzmarker_implied_feat"},
            }})
            def fake_list(cmd, cwd, env, timeout, out_p, err_p):
                out_p.write_text(fake_bins, encoding="utf-8")
                err_p.write_text("", encoding="utf-8")
                return 0, ""
            rec_ok = dict(errors=[], cases=[])
            with patch.object(runner.seal, "run", side_effect=fake_list):
                invs, ec = runner._discover_invocations(["cargo", "nextest", "run"], "zzmarker-alpha", meta_alpha, areas["a01"], {}, Path("cfg"), roots["core"], 9e9, st, "a01", rec_ok)
            self.assertEqual(ec, "")
            self.assertEqual(len(invs), 2)
            self.assertIn("--binaries-metadata", invs[0][0])
            selected = json.loads(Path(invs[0][0][-1]).read_text())["rust-binaries"]
            self.assertEqual({b["binary-name"] for b in selected.values()}, {"zzmarker_alpha", "zzmarker-tool", "zzmarker_default_feat", "zzmarker_implied_feat", "zzmarker_reads"})
            self.assertEqual(invs[1][0][:3], ["cargo", "test", "--locked"])
            self.assertIn("zzmarker_plain", invs[1][0])
            # Without exception, unrun target makes area RED and names it.
            no_exc_spec = dict(areas["a01"], exceptions={})
            rec_bad = dict(errors=[], cases=[])
            with patch.object(runner.seal, "run", side_effect=fake_list):
                _, ec_bad = runner._discover_invocations(["cargo", "nextest", "run"], "zzmarker-alpha", meta_alpha, no_exc_spec, {}, Path("cfg"), roots["core"], 9e9, st, "a01", rec_bad)
            self.assertEqual(ec_bad, "CI-FAULT")
            self.assertIn("test:zzmarker_needs_feature", rec_bad["errors"][0]["text"])
            # _harness_false normalizes hyphens for [lib] and [proc-macro] default/explicit names.
            hf_dir = st / "hf"
            hf_dir.mkdir()
            (hf_dir / "Cargo.toml").write_text('[package]\nname = "hyp-crate"\nversion = "0.1.0"\nedition = "2021"\n[lib]\nproc-macro = true\nharness = false\n')
            self.assertEqual(runner._harness_false(hf_dir / "Cargo.toml"), {("proc-macro", "hyp_crate")})
            (hf_dir / "Cargo.toml").write_text('[package]\nname = "hyp-crate"\nversion = "0.1.0"\nedition = "2021"\n[lib]\nname = "my-lib"\nharness = false\n')
            self.assertEqual(runner._harness_false(hf_dir / "Cargo.toml"), {("lib", "my_lib")})
            # _discover_invocations maps proc-macro to --lib in nextest.
            meta_pm = {"manifest_path": str(roots["core"] / "pm/Cargo.toml"), "targets": [{"name": "zzmarker_pm", "kind": ["proc-macro"], "test": True}]}
            def fake_pm(cmd, cwd, env, timeout, out_p, err_p):
                out_p.write_text(json.dumps({"rust-binaries": {"p": {"kind": "proc-macro", "binary-name": "zzmarker_pm"}}}), encoding="utf-8")
                err_p.write_text("", encoding="utf-8")
                return 0, ""
            with patch.object(runner.seal, "run", side_effect=fake_pm):
                pm_invs, pm_ec = runner._discover_invocations(["cargo", "nextest", "run"], "zzmarker-pm", meta_pm, areas["a01"], {}, Path("cfg"), roots["core"], 9e9, st, "a01", dict(errors=[]))
            self.assertEqual(pm_ec, "")
            self.assertIn("zzmarker_pm", Path(pm_invs[0][0][-1]).read_text())
            # why.public_surfaces skips cancelled runner_id=0 job log while scanning other jobs.
            seen_gh = []
            def fake_gh(argv, **kw):
                seen_gh.append(argv)
                return '{"head_sha":"' + "a" * 40 + '"}' if "actions/runs/" in argv[-1] else "ok"
            with patch.object(why.subprocess, "check_output", side_effect=fake_gh):
                surf = why.public_surfaces("99", "o/r", [
                    {"id": 1, "conclusion": "failure", "runner_id": 100},
                    {"id": 2, "conclusion": "cancelled", "runner_id": 0},
                ])
            self.assertIn("log-1", surf)
            self.assertNotIn("log-2", surf)
            self.assertIn("annotations-2", surf)
            # _write_nextest_config pins [store] dir inside target_dir and preserves [profile.ci].
            import tomllib
            cfg_p = runner._write_nextest_config(st, st / "t")
            parsed = tomllib.loads(cfg_p.read_text(encoding="utf-8"))
            self.assertEqual(parsed["store"]["dir"], (st / "t/nextest").as_posix())
            self.assertEqual(parsed["profile"]["ci"]["junit"]["path"], "junit.xml")
            # Missing junit.xml on rc=100 in explicit case mode fails CI-FAULT (never silently skips verify).
            no_junit = st / "t2"
            with patch.object(runner.seal, "run", return_value=(100, "")):
                with self.assertRaises(LookupError):
                    runner._run_area("a01", areas["a01"], roots["core"], "cases", "linux", {}, cfg_p, no_junit, 9e9, st, dict(errors=[], cases=[]))

    def test_reused_metadata_missing_empty_and_zero_tests_are_red(self):
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            spec = dict(features=[], exceptions={}, packages=["sample"], cases={}, failed=[])
            meta = dict(targets=[dict(name="sample", kind=["lib"], test=True)])
            args = ([], "sample", meta, spec, {}, d / "cfg", d, 9e9, d, "a01")
            with patch.object(runner.seal, "run", return_value=(0, "")):
                with self.assertRaises(FileNotFoundError):
                    runner._discover_invocations(*args, dict(errors=[]))
                (d / "a01-sample-list.stdout").write_text("")
                with self.assertRaises(json.JSONDecodeError):
                    runner._discover_invocations(*args, dict(errors=[]))
                (d / "a01-sample-list.stdout").write_text('{"rust-binaries":{}}')
                invs, code = runner._discover_invocations(*args, dict(errors=[]))
                self.assertEqual((invs, code), ([], "CI-FAULT"))
            # A successful census followed by a nextest no-tests exit cannot pass.
            with patch.object(runner, "_discover_invocations", return_value=([(["cargo", "nextest", "run", "--no-tests=fail"], None)], "")), patch.object(runner.seal, "run", return_value=(4, "")):
                self.assertEqual(runner._run_area("a01", spec, d, "all", "linux", {}, d / "cfg", d, 9e9, d, dict(errors=[])), "CI-FAULT")

    def test_point4_why_skips_source_age_keeps_duplicate_zips_and_handles_empty_failure(self):
        with tempfile.TemporaryDirectory() as td:
            st = Path(td)
            zdir = st / "zips"
            zdir.mkdir()
            age, key, pub = self._age_pair(st)
            # Build two zips each containing diag.age, plus one zip containing source.age (must be skipped).
            for idx, label in ((0, "first-area"), (1, "second-area")):
                d = st / f"d{idx}"
                d.mkdir()
                sum_d = seal.summary([dict(stage="report", ran="a01", not_run="a02", failed=1, code="TEST-FAILED", **{"class": "APP"})], d)
                (d / "a01-0.junit.xml").write_text('<testsuites><testsuite name="s"><testcase name="t_empty"><failure/></testcase></testsuite></testsuites>')
                (d / "driver.log").write_text("boom line\n")
                with patch.dict(os.environ, {"KD_AGE": age, "KD_TEST_RECIPIENT": pub}):
                    sealed = seal.seal(st / f"s{idx}", d, dict(stage="report", system=label, summary_sha256=sum_d, ran=[dict(id="a01", label=label, status="failed")], not_run=[], errors=[dict(code="TEST-FAILED", area="a01")]))
                with zipfile.ZipFile(zdir / f"app-diag-{idx}.zip", "w") as zf:
                    zf.writestr("diag.age", sealed.read_bytes())
            with zipfile.ZipFile(zdir / "app-core-1.zip", "w") as zf:
                zf.writestr("source.age", b"not-a-diag-envelope")
            ages = why.collect_diag_paths(zdir, st / "ext")
            self.assertEqual(len(ages), 2)
            out = [why.format_record(why.open_envelope(a, st / f"o{i}", key), st / f"o{i}") for i, a in enumerate(ages)]
            joined = "\n".join(out)
            self.assertIn("first-area", joined)
            self.assertIn("second-area", joined)
            self.assertIn("FAIL t_empty:", joined)
            self.assertIn("driver.log: boom line", joined)

    def test_workflows_all_five_preserve_security_boundary(self):
        root = Path(__file__).resolve().parents[2]
        for wf in ("app-linux.yml", "app-windows.yml", "app-macos.yml", "app-android.yml", "app-ios.yml"):
            text = (root / ".github/workflows" / wf).read_text()
            self.assertIn("permissions: {}", text)
            self.assertIn("cache-mode: none", text)
            self.assertIn("guard.py", text)
            self.assertNotIn("dtolnay/rust-toolchain", text)
            if wf in ("app-linux.yml", "app-windows.yml", "app-macos.yml"):
                self.assertIn("KD_TEST_TIMEOUT_SECONDS: '1800'", text)
                self.assertNotIn("KD_CHANGED_FILES:", text)
                self.assertNotIn("CORE_SHA:", text)
                self.assertNotIn("TOOLS_SHA:", text)
                self.assertIn("timeout-minutes: 60", text)
                build_part = text.split("slot 1")[1]
                self.assertNotIn("secrets.", build_part)
                self.assertNotIn("environment:", build_part)
            else:
                self.assertNotIn("secrets.", text)


if __name__ == "__main__":
    unittest.main()
