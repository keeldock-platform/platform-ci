import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
import types
from unittest.mock import patch
import acquire

class DispatchPrivacyTests(unittest.TestCase):
    def test_artifact_download_retries_only_transient_status_and_preserves_failure(self):
        failure=lambda status:types.SimpleNamespace(returncode=1,stdout=b'',stderr=('HTTP '+str(status)).encode())
        success=types.SimpleNamespace(returncode=0,stdout=b'archive',stderr=b'')
        with patch.object(acquire,'gh_env',return_value={}), patch.object(acquire.time,'sleep'), patch.object(acquire.subprocess,'run',side_effect=[failure(404),success]) as run:
            self.assertEqual(acquire._download_artifact(Path('.'),1,9e9),b'archive')
            self.assertEqual(run.call_count,2)
            self.assertIn('--allow-escape-sequences',run.call_args.args[0])
        with patch.object(acquire,'gh_env',return_value={}), patch.object(acquire.time,'sleep'), patch.object(acquire.subprocess,'run',return_value=failure(503)) as run:
            with self.assertRaises(RuntimeError):acquire._download_artifact(Path('.'),1,9e9)
            self.assertEqual(run.call_count,3)
        with patch.object(acquire,'gh_env',return_value={}), patch.object(acquire.subprocess,'run',return_value=failure(403)) as run:
            with self.assertRaises(RuntimeError):acquire._download_artifact(Path('.'),1,9e9)
            self.assertEqual(run.call_count,1)

    def test_hosted_inputs_are_read_from_event_without_printing(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'event.json'
            inputs=dict(core_sha='1'*40,tools_sha='2'*40,changed_files='synthetic/private/path.rs')
            p.write_text(json.dumps(dict(inputs=inputs)))
            output=io.StringIO()
            with patch.dict(os.environ,dict(GITHUB_ACTIONS='true',GITHUB_EVENT_PATH=str(p),CORE_SHA='stale'),clear=True), contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                self.assertEqual(acquire.dispatch_inputs(),inputs)
            self.assertEqual(output.getvalue(),'')

    def test_bad_or_oversized_event_inputs_are_red(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'event.json'
            with patch.dict(os.environ,dict(GITHUB_ACTIONS='true',GITHUB_EVENT_PATH=str(p)),clear=True):
                p.write_text('{"inputs":{"core_sha":23}}')
                with self.assertRaises(ValueError):acquire.dispatch_inputs()
                p.write_bytes(b' '*(1024*1024+1))
                with self.assertRaises(ValueError):acquire.dispatch_inputs()
