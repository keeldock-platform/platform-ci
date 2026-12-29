"""Refuse incomplete public evidence, including red jobs."""
import contextlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import why
import run
import hashlib
import install_rust


class Completeness(unittest.TestCase):
    def test_missing_artifact_page_refused(self):
        replies = [json.dumps([{"jobs": []}]), json.dumps([{"total_count": 2, "artifacts": [{"id": 1}]}])]
        with tempfile.TemporaryDirectory() as temp, patch.object(why, "gh", side_effect=replies):
            with self.assertRaises(ValueError):
                why.download("123", "example/ci", Path(temp))

    def test_failed_download_refused(self):
        replies = [json.dumps([{"jobs": []}]), json.dumps([{"total_count": 1, "artifacts": [{"id": 1, "name": "app-part"}]}])]
        with tempfile.TemporaryDirectory() as temp, patch.object(why, "gh", side_effect=replies), patch.object(why.subprocess, "run", side_effect=subprocess.CalledProcessError(1, ["gh"])):
            with self.assertRaises(subprocess.CalledProcessError):
                why.download("123", "example/ci", Path(temp))

    def test_failed_job_summary_is_required(self):
        def gh(*args):
            if "--log" in args: return "log"
            if "--slurp" in args: return '[{"check_runs": []}]'
            if any("actions/runs/" in str(a) and not str(a).endswith("artifacts?per_page=100") for a in args): return '{"head_sha":"abc"}'
            return '{}'
        with patch.object(why, "gh", side_effect=gh), patch.object(why.urllib.request, "urlopen", return_value=contextlib.closing(io.BytesIO(b"deferred summary"))):
            with self.assertRaises(ValueError):
                why.public_surfaces("123", "example/ci", [dict(id=1, html_url="https://example.invalid", conclusion="failure")])

    def test_unreadable_expected_part_fails_command(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(why, "open_parts", return_value=([], ["part-1.age"])):
            self.assertEqual(why.main(["--local", temp, "--out", temp]), 1)

    def test_archive_hash_mismatch_removes_download(self):
        with tempfile.TemporaryDirectory() as temp:
            target = Path(temp) / "archive"
            with patch.object(install_rust.urllib.request, "urlopen", return_value=contextlib.closing(io.BytesIO(b"wrong"))):
                with self.assertRaises(ValueError):
                    install_rust.checked("https://example.invalid/archive", "0" * 64, target)
            self.assertFalse(target.exists())
            with patch.object(install_rust.urllib.request, "urlopen", return_value=contextlib.closing(io.BytesIO(b"reviewed"))):
                install_rust.checked("https://example.invalid/archive", hashlib.sha256(b"reviewed").hexdigest(), target)
            self.assertEqual(target.read_bytes(), b"reviewed")

    def test_phone_toolchain_failure_is_machine_cause(self):
        self.assertEqual(run.classify("error: toolchain '1.99.1-aarch64-apple-darwin' is not installed", "COMPILE"), "SETUP-TOOLCHAIN")

    def test_marker_case_is_ignored(self):
        self.assertIn("LEAK ALARM", why.leak_alarm([], "ZzMaRkEr", ["zzmarker"]))
