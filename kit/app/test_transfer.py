"""Source-free acquisition and receiver protocol tests; no compiler or live credential use."""
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import types
import urllib.error
import zipfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fetch
import plan
import run
import tools_transfer as transfer
import why


class Transfer(unittest.TestCase):
    def test_existing_map_root_alias_and_invalid_variants(self):
        source = dict(alias="registered", owner="example-org", repository="sample", repository_id=1,
                      branch="main", secret_slot="SOURCE_READ_01")
        mapping = dict(schema_version=1, concern="core", root="registered", sources=[source])
        self.assertEqual(fetch.read_map(json.dumps(mapping))["core"]["slot"], "SOURCE_READ_01")
        for bad in (dict(mapping, schema_version=True), dict(mapping, concern="tools"),
                    dict(mapping, root="absent"), dict(mapping, sources=[dict(source, branch="../bad")]),
                    dict(mapping, sources=[dict(source, secret_slot="SOURCE_READ_02")]),
                    dict(mapping, sources=[source, source])):
            with self.subTest(bad=bad), self.assertRaises(fetch.FetchFailed):
                fetch.read_map(json.dumps(bad))

    def test_root_and_ui_workspaces_without_standalone_probes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            for folder in (".", "ui", "fuzz", "runtime"):
                target=root/folder;target.mkdir(exist_ok=True);(target/"Cargo.toml").write_text("[workspace]\n")
            self.assertEqual(plan.workspaces(root), [".", "ui"])
            self.assertEqual(plan.DEFAULTS["variant"], "gpui-fast")
            self.assertEqual(plan.DEFAULTS["features"], ["jq"])

    @unittest.skipUnless(shutil.which("age") and shutil.which("age-keygen"), "local verified age fixture required")
    def test_made_up_multi_receiver_handoff_and_replay_refusal(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, dict(
                PATH=os.environ["PATH"], KD_AGE=shutil.which("age"), GITHUB_RUN_ID="1",
                GITHUB_RUN_ATTEMPT="1", GITHUB_SHA="a"*40), clear=True):
            root=Path(tmp);peers={}
            for part in (1,2,3):
                peer=root/str(part)/"app-peer"
                transfer.init_peer(peer,"macos",part)
                peers[part]=(peer/"public.json").read_bytes()
                self.assertNotIn(b"zzmarker",peers[part].lower())
            producer=root/"producer";producer.mkdir()
            with patch.object(transfer,"wait",side_effect=lambda state,name,member: peers[int(name.rsplit("-",1)[1])]), patch.object(transfer,"mint",side_effect=AssertionError("live mint prohibited")):
                transfer.produce(run.Job(producer,"fetch"),"macos",[1,2,3],"made-up","",[])
            core_producer=root/"core-producer";core_producer.mkdir()
            with patch.dict(os.environ,dict(APP_ACQUIRE_ALIAS="core")), patch.object(transfer,"wait",side_effect=lambda state,name,member: peers[int(name.rsplit("-",1)[1])]), patch.object(transfer,"mint",side_effect=AssertionError("live mint prohibited")):
                transfer.produce(run.Job(core_producer,"fetch"),"macos",[1,2,3],"made-up","",[])
            core_payload=(core_producer/"cipher/source.age").read_bytes()
            manifest=json.loads((producer/"manifest.json").read_text())
            payload=(producer/"cipher/source.age").read_bytes()
            self.assertTrue(payload.startswith(b"age-encryption.org/v1\n"))
            self.assertNotIn(b"zzmarker",payload.lower())
            self.assertFalse((producer/"source.tar").exists())
            self.assertFalse((producer/"source.bundle").exists())
            for part in (1,2):
                state=root/("receiver"+str(part));state.mkdir()
                with patch.dict(os.environ,dict(RUNNER_TEMP=str(root/str(part)))), patch.object(transfer,"wait",side_effect=lambda state,name,member: core_payload if name.startswith("app-core-") else payload):
                    if part == 1:
                        checkout,mirror,info=transfer.receive(run.Job(state,"fetch"),manifest["sha"],"made-up")
                    else:
                        import capture
                        job=run.Job(state,"fetch")
                        with patch.dict(os.environ,dict(KD_SOURCE="made-up",KD_SYSTEM="macos",APP_TOOLS_TRANSFER="true")), patch.object(capture,"reserve"):
                            self.assertEqual(run.stage_fetch(job),0)
                        config=job.load("config")
                        self.assertEqual(config["shas"]["tools"],manifest["sha"])
                        self.assertEqual(set(config["roots"]),{"core","tools"})
                        checkout=Path(config["roots"]["tools"]);info=dict(id=2)
                self.assertTrue(checkout.is_dir())
                self.assertEqual(info["id"],2)
                self.assertFalse((root/str(part)/"app-peer/receiver.key").exists())
                self.assertTrue(any(b"zzmarker" in p.read_bytes().lower() for p in checkout.rglob("*.rs")))
            state=root/"replay";state.mkdir()
            with patch.dict(os.environ,dict(RUNNER_TEMP=str(root/"3"),GITHUB_RUN_ATTEMPT="2")), patch.object(transfer,"wait",return_value=payload), self.assertRaises(ValueError):
                transfer.receive(run.Job(state,"fetch"),manifest["sha"],"made-up")
            self.assertFalse((root/"3/app-peer/receiver.key").exists())

    def test_mint_scope_and_no_coverage_without_live_key(self):
        fixture=dict(SOURCE_READER_PRIVATE_KEY="fixture", SOURCE_READER_CLIENT_ID="fixture-client",
                     SOURCE_READER_INSTALLATION_ID="42", SOURCE_REPOSITORY_OWNER="example-org")
        donor=types.SimpleNamespace(_app_key_pem=lambda raw: "fixture")
        with patch.object(transfer.os,"MFD_CLOEXEC",1,create=True), patch.dict(os.environ,fixture,clear=True), patch.dict(sys.modules,{"linux_source_build":donor}), patch.object(transfer.os,"memfd_create",side_effect=lambda *a: os.open(os.devnull,os.O_RDWR),create=True), patch.object(transfer.subprocess,"run",return_value=types.SimpleNamespace(stdout=b"fixture-signature")):
            def answers(path,token,method="GET",payload=None):
                if path=="/app/installations/42":return dict(id=42,account=dict(login="example-org"))
                if method=="POST":
                    self.assertEqual(payload,dict(repository_ids=[transfer.TOOLS_ID],permissions=dict(contents="read")))
                    return dict(token="fixture-bearer",permissions=dict(contents="read",metadata="read"))
                return dict(total_count=1,repositories=[dict(id=transfer.TOOLS_ID,full_name="example-org/sample",fork=False)])
            with patch.object(transfer,"api",side_effect=answers):
                token,info=transfer.mint()
                self.assertEqual(token,"fixture-bearer")
                self.assertEqual(info["id"],transfer.TOOLS_ID)
            def not_covered(path,token,method="GET",payload=None):
                if method=="POST":raise urllib.error.HTTPError("https://api.github.com",422,"fixture",{},None)
                return dict(id=42,account=dict(login="example-org"))
            with patch.object(transfer,"api",side_effect=not_covered), self.assertRaises(transfer.NotCovered):
                transfer.mint()
            calls=[]
            def too_wide(path,token,method="GET",payload=None):
                calls.append((path,method))
                if path.startswith("/installation/repositories"):return dict(total_count=2,repositories=[])
                return answers(path,token,method,payload)
            with patch.object(transfer,"api",side_effect=too_wide), self.assertRaises(ValueError):
                transfer.mint()
            self.assertIn(("/installation/token","DELETE"),calls)
        with patch.object(transfer,"api",side_effect=[None,urllib.error.HTTPError("https://api.github.com",401,"fixture",{},None)]):
            transfer.revoke("fixture-bearer")
        with patch.object(transfer,"api",side_effect=[None,{}]), self.assertRaises(ValueError):
            transfer.revoke("fixture-bearer")

    def test_missing_app_repository_has_one_plain_public_line(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ,dict(RUNNER_TEMP=tmp,KD_SOURCE="made-up",KD_SYSTEM="linux"),clear=True), patch.object(transfer.public,"redirect"), patch.object(transfer.public,"_fd",1), patch.object(run,"guard"), patch.object(transfer,"produce",side_effect=transfer.NotCovered), patch.object(run.Job,"seal"), patch.object(transfer.os,"write") as write:
            os.environ["APP_PARTS"]="[1]"
            self.assertEqual(transfer.main("producer"),1)
            self.assertEqual([call.args[1] for call in write.call_args_list],[b"Tools reader does not cover the requested repository; stopped.\n"])

    def test_new_public_artifacts_are_bounded_and_scanned_uncompressed(self):
        record=dict(GITHUB_RUN_ID="1",GITHUB_RUN_ATTEMPT="1",GITHUB_SHA="a"*40,
                    system="linux",part=1,recipient="age1"+"q"*58)
        def archive(entries):
            output=io.BytesIO()
            with zipfile.ZipFile(output,"w",zipfile.ZIP_DEFLATED) as zipped:
                for name,data in entries:zipped.writestr(name,data)
            return output.getvalue()
        for name,entries,accepted in (
                ("app-peer-1-linux-1",[("public.json",json.dumps(record))],True),
                ("app-peer-1-linux-1",[("public.json",json.dumps(dict(record,part=2)))],False),
                ("app-tools-1",[("source.age",b"age-encryption.org/v1\nzzmarker fixture")],True),
                ("app-tools-1",[("source.age",b"age-encryption.org/v1\n"),("extra",b"fixture")],False)):
            with self.subTest(name=name,accepted=accepted), tempfile.TemporaryDirectory() as tmp:
                folder=Path(tmp);payload=archive(entries)
                inventory=json.dumps([dict(total_count=1,artifacts=[dict(id=1,name=name,expired=False)])])
                with patch.object(why,"gh",side_effect=[json.dumps([dict(jobs=[])]),inventory,inventory]), patch.object(why.subprocess,"run",return_value=types.SimpleNamespace(stdout=payload)):
                    if accepted:
                        why.download("1","example-org/sample",folder)
                        public_bytes=b"".join(p.read_bytes() for p in (folder/"public-artifacts").iterdir())
                        if name=="app-tools-1":self.assertIn(b"zzmarker",public_bytes)
                    else:
                        with self.assertRaises(ValueError):why.download("1","example-org/sample",folder)

    def test_parent_key_is_only_mapped_in_producer_step(self):
        root=Path(__file__).resolve().parents[2]
        for system in ("linux","windows","macos"):
            text=(root/(".github/workflows/app-"+system+".yml")).read_text()
            acquire,build=text.split("  part:\n")
            self.assertIn("'source-read'",acquire)
            self.assertEqual(acquire.count("secrets.SOURCE_READER_PRIVATE_KEY"),1)
            self.assertNotIn("SOURCE_READER_PRIVATE_KEY",build)
            self.assertIn("'source-read-core'",acquire)
            self.assertNotIn("secrets.SOURCE_",build)
            self.assertNotIn("SOURCE_READ_02",build)
            self.assertNotIn("KD_"+system+":",text)

if __name__ == "__main__":
    unittest.main()
