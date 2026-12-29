"""Exact trusted summary bytes and custody regressions, without a browser."""
import ast
from collections import Counter
import hashlib
import shutil
import subprocess
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parent))
import public
import capture
import run
import why

class Summary(unittest.TestCase):
    def test_exact_bytes_hash_and_seal_binding(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);job=run.Job(root,"report");target=root/"public-summary"
            with patch.dict(os.environ,dict(GITHUB_STEP_SUMMARY=str(target))):
                public.summary([dict(stage="report",programs=2,passed=1,failed=1)],job.capture.directory)
            payload=target.read_bytes()
            self.assertEqual((job.capture.directory/"summary-status.txt").read_text(),"written\n")
            self.assertEqual(payload,b"    app-ci stage=report programs=2 passed=1 failed=1\n")
            self.assertEqual((job.capture.directory/"summary.txt").read_bytes(),payload)
            digest=hashlib.sha256(payload).hexdigest()
            self.assertEqual((job.capture.directory/"summary.sha256").read_text().strip(),digest)
            with patch.object(capture,"seal") as seal:job.seal()
            self.assertEqual(seal.call_args.args[2]["summary_sha256"],digest)

    def test_marker_path_and_unknown_fields_cannot_enter_formatted_summary(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            with patch.dict(os.environ,{},clear=True):
                public.summary([dict(stage="zzmarker/private-file.rs"),dict(unexpected="zzmarker")],root)
            text=(root/"summary.txt").read_text()
            self.assertNotIn("zzmarker",text)
            self.assertEqual(text.count("code=POLICY-REFUSED"),2)

    def test_unexpected_prior_summary_is_not_silently_accepted(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);target=root/"public-summary";target.write_text("unexpected")
            with patch.dict(os.environ,dict(GITHUB_STEP_SUMMARY=str(target))),self.assertRaises(RuntimeError):
                public.summary([dict(stage="report")],root/"evidence")

    def test_children_receive_no_summary_command_file(self):
        with tempfile.TemporaryDirectory() as folder,patch.dict(os.environ,dict(GITHUB_STEP_SUMMARY="private-command-file")):
            self.assertNotIn("GITHUB_STEP_SUMMARY",capture.environment(Path(folder)))

    def test_helper_rejects_missing_corrupt_or_unlisted_summary(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            with patch.dict(os.environ,{},clear=True):public.summary([dict(stage="report",programs=1)],root)
            record=dict(summary_sha256=(root/"summary.sha256").read_text().strip())
            why.verify_summary(record,root)
            self.assertTrue(record["summary_verified"])
            (root/"summary.txt").write_text("zzmarker/private-file.rs")
            with self.assertRaises(ValueError):why.verify_summary(record,root)
            digest=hashlib.sha256((root/"summary.txt").read_bytes()).hexdigest()
            (root/"summary.sha256").write_text(digest)
            with self.assertRaises(ValueError):why.verify_summary(dict(summary_sha256=digest),root)
            (root/"summary.txt").unlink()
            with self.assertRaises(OSError):why.verify_summary(record,root)

    def test_hosted_missing_summary_file_fails(self):
        with tempfile.TemporaryDirectory() as folder,patch.dict(os.environ,dict(GITHUB_ACTIONS="true"),clear=True),self.assertRaises(RuntimeError):
            public.summary([dict(stage="report")],Path(folder))

    def test_summary_callsite_inventory_stays_complete(self):
        root=Path(__file__).resolve().parent
        calls=Counter()
        for file in root.glob("*.py"):
            if file.name.startswith("test_"):continue
            tree=ast.parse(file.read_text())
            for node in ast.walk(tree):
                if isinstance(node,ast.Call) and isinstance(node.func,ast.Attribute) and isinstance(node.func.value,ast.Name) and node.func.value.id=="public" and node.func.attr=="summary":calls[file.name]+=1
            if "GITHUB_STEP_SUMMARY" in file.read_text():self.assertIn(file.name,("public.py","dry_run.py"))
        self.assertEqual(calls,Counter({"run.py":2,"tools_transfer.py":1}))

    @unittest.skipUnless(shutil.which("age") and shutil.which("age-keygen"),"local age fixture required")
    def test_exact_summary_survives_real_encrypted_envelope(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);key=root/"fixture.key"
            subprocess.run([shutil.which("age-keygen"),"-o",str(key)],capture_output=True,check=True)
            recipient=subprocess.check_output([shutil.which("age-keygen"),"-y",str(key)],text=True).strip()
            target=root/"public-summary"
            env=dict(PATH=os.environ["PATH"],KD_AGE=shutil.which("age"),KD_TEST_RECIPIENT=recipient,GITHUB_STEP_SUMMARY=str(target))
            with patch.dict(os.environ,env,clear=True):
                job=run.Job(root/"state","report")
                public.summary([dict(stage="report",programs=1,passed=1)],job.capture.directory)
                job.seal()
            records,broken=why.open_parts(root/"state/upload",root/"opened",key)
            self.assertFalse(broken)
            self.assertEqual(len(records),1)
            self.assertTrue(records[0]["summary_verified"])
            self.assertEqual(records[0]["summary_delivery"],"written")
            self.assertEqual((Path(records[0]["folder"])/"summary.txt").read_bytes(),target.read_bytes())
