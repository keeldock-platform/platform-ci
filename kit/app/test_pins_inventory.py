"""Git-only fixture closure and live-inventory consistency; never a hosted dispatch."""
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import types
import unittest
from unittest.mock import patch
import zipfile

import capture
import check_pins
import madeup
import tools_transfer as transfer


class PinsAndInventory(unittest.TestCase):
    def test_all_made_up_input_sets_keep_every_registered_pin(self):
        self.assertEqual(check_pins.fixtures(), 8)

    def test_made_up_writes_lf_for_cross_os_binding(self):
        # On Windows, Path.write_text translates "\n" to "\r\n" when newline is None.
        # Simulate LF and CRLF defaults so every OS catches commit-SHA drift that
        # breaks cross-OS tools_transfer.receive("source binding").
        real_write_text = Path.write_text

        def with_default_newline(default):
            def writer(path, data, encoding=None, errors=None, newline=None):
                return real_write_text(path, data, encoding=encoding or "utf-8", errors=errors,
                                       newline=default if newline is None else newline)
            return writer

        for faults in check_pins.SCENARIOS:
            with self.subTest(faults=faults), tempfile.TemporaryDirectory() as lf_dir, tempfile.TemporaryDirectory() as crlf_dir:
                lf_state, crlf_state = Path(lf_dir), Path(crlf_dir)
                with patch.object(Path, "write_text", with_default_newline("\n")):
                    _, lf_shas = madeup.build(lf_state, capture.Capture(lf_state / "cap"), list(faults))
                with patch.object(Path, "write_text", with_default_newline("\r\n")):
                    _, win_shas = madeup.build(crlf_state, capture.Capture(crlf_state / "cap"), list(faults))
                self.assertEqual(win_shas, lf_shas)

    def test_missing_and_unreachable_reverse_pin_refuse(self):
        # Both directions matter. An object outside the handed-off tip's history
        # exists locally but will not be included in that tip's Git bundle.
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);roots={};sources={};shas={};commits={}
            for alias in ("core","tools"):
                folder=root/alias;folder.mkdir();roots[alias]=folder
                git=lambda *args: subprocess.check_output(["git",*args],cwd=folder,env=capture.environment(root,dict(
                    GIT_AUTHOR_NAME="fixture",GIT_AUTHOR_EMAIL="fixture@example.invalid",GIT_COMMITTER_NAME="fixture",
                    GIT_COMMITTER_EMAIL="fixture@example.invalid")),stderr=subprocess.DEVNULL,text=True).strip()
                git("init","--quiet");git("-c","commit.gpgsign=false","commit","--quiet","--allow-empty","-m","fixture base")
                commits[alias]=git("rev-parse","HEAD")
                sources[alias]=dict(url="https://github.com/example-org/"+alias)
                if alias=="tools":
                    git("-c","commit.gpgsign=false","commit","--quiet","--allow-empty","-m","outside")
                    orphan=git("rev-parse","HEAD");git("reset","--hard",commits[alias])
            def lock(alias,other,revision):
                folder=roots[alias]
                (folder/"Cargo.lock").write_text('version = 3\n[[package]]\nname="fixture"\nversion="0.1.0"\nsource="git+'+sources[other]["url"]+'?rev='+revision+'#'+revision+'"\n')
                subprocess.run(["git","add","Cargo.lock"],cwd=folder,check=True,capture_output=True)
                subprocess.run(["git","-c","commit.gpgsign=false","-c","user.name=fixture","-c","user.email=fixture@example.invalid","commit","--quiet","-m","pin"],cwd=folder,check=True,capture_output=True)
                shas[alias]=subprocess.check_output(["git","rev-parse","HEAD"],cwd=folder,text=True).strip()
            lock("core","tools",commits["tools"]);lock("tools","core",commits["core"])
            self.assertEqual(check_pins.verify(roots,sources,shas,root),2)
            for missing in ("0"*40,orphan):
                with self.subTest(revision=missing):
                    lock("core","tools",missing)
                    with self.assertRaises(subprocess.CalledProcessError):check_pins.verify(roots,sources,shas,root)
            lock("core","tools",commits["tools"]);lock("tools","core","0"*40)
            with self.assertRaises(subprocess.CalledProcessError):check_pins.verify(roots,sources,shas,root)

    def response(self,count,entries):
        return types.SimpleNamespace(stdout=json.dumps([dict(total_count=count,artifacts=entries)]).encode())

    def test_upload_churn_retries_whole_list_without_using_partial_entries(self):
        with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ,dict(GITHUB_RUN_ID="1",ACTIONS_READ_TOKEN="fixture")), patch.object(transfer.time,"sleep") as sleep:
            partial=self.response(2,[dict(id=1)]);complete=self.response(2,[dict(id=1),dict(id=2)])
            with patch.object(transfer.subprocess,"run",side_effect=[partial,complete]) as api:
                self.assertEqual(transfer.artifacts(Path(temp)),[dict(id=1),dict(id=2)])
                self.assertEqual(api.call_count,2);sleep.assert_called_once_with(1)

    def test_persistent_missing_duplicate_or_empty_inventory_fails_closed(self):
        for response in (self.response(2,[dict(id=1)]),self.response(2,[dict(id=1),dict(id=1)]),types.SimpleNamespace(stdout=b"[]")):
            with self.subTest(response=response.stdout), tempfile.TemporaryDirectory() as temp, patch.dict(os.environ,dict(GITHUB_RUN_ID="1",ACTIONS_READ_TOKEN="fixture")), patch.object(transfer.time,"sleep") as sleep, patch.object(transfer.subprocess,"run",return_value=response) as api:
                with self.assertRaisesRegex(ValueError,"incomplete artifact inventory"):transfer.artifacts(Path(temp))
                self.assertEqual(api.call_count,5);self.assertEqual(sleep.call_count,4)

    def test_missing_expected_artifact_times_out_and_unexpected_file_refuses(self):
        with patch.object(transfer.time,"monotonic",side_effect=[0,0,3301]), patch.object(transfer.time,"sleep"), patch.object(transfer,"download",return_value=None):
            with self.assertRaises(TimeoutError):transfer.wait(Path("unused"),"app-tools-1","source.age")
        artifact=dict(id=1,name="app-tools-1",expired=False,workflow_run=dict(id=1,head_sha="a"*40))
        for names in (["source.age"],["source.age","extra"],["../source.age"],[]):
            output=io.BytesIO()
            with zipfile.ZipFile(output,"w") as archive:
                for name in names:archive.writestr(name,b"fixture")
            with self.subTest(names=names), tempfile.TemporaryDirectory() as temp, patch.dict(os.environ,dict(GITHUB_RUN_ID="1",GITHUB_SHA="a"*40,ACTIONS_READ_TOKEN="fixture")), patch.object(transfer,"artifacts",return_value=[artifact]), patch.object(transfer.subprocess,"run",return_value=types.SimpleNamespace(stdout=output.getvalue())):
                if names==["source.age"]:self.assertEqual(transfer.download(Path(temp),"app-tools-1","source.age"),b"fixture")
                else:
                    with self.assertRaisesRegex(ValueError,"unexpected artifact layout"):transfer.download(Path(temp),"app-tools-1","source.age")


if __name__=="__main__":unittest.main()
