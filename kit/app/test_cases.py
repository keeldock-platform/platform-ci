"""Exact-name native runner and pinned-list boundary checks; synthetic source only."""
import copy,json,os,shutil,sys,tempfile,time,unittest,xml.etree.ElementTree as ET
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parent))
import cases,run,public
ROOT=Path(__file__).resolve().parents[2]

class Cases(unittest.TestCase):
    def spec(self,name="tests::pass"):
        row=dict(folder=".",package="fixture",kind="lib",target="fixture",cases=[dict(name=name,reason="changed")])
        return dict(schema=1,systems=dict(linux=[row],windows=[copy.deepcopy(row)]))

    def test_private_schema_mapping_and_unsupported_refusal(self):
        spec=cases.parse(json.dumps(self.spec()))
        p=dict(id="u0001",alias="core",folder=".",package="fixture",kind="lib",target="fixture",runner="nextest",excluded="")
        other=dict(p,id="u0002",target="other")
        cases.apply([p,other],dict(core=spec),"linux")
        self.assertEqual(p["cases"],["tests::pass"])
        self.assertTrue(other["excluded"])
        for change in ({"target":"missing"},{"runner":"cargo"},{"excluded":"source exclusion"}):
            with self.assertRaises(ValueError):cases.apply([dict(p,**change)],dict(core=spec),"windows")
        bad=self.spec();bad["systems"]["linux"][0]["cases"]*=2
        with self.assertRaises(ValueError):cases.parse(json.dumps(bad))
        with self.assertRaises(ValueError):cases.parse(json.dumps(dict(self.spec(),extra="private")))

    def test_names_and_counts_require_every_case_once_and_not_skipped(self):
        suite=ET.fromstring('<testsuite><testcase name="tests::pass"/></testsuite>')
        cases.verify(["tests::pass"],dict(fixture=suite))
        for xml in ('<testsuite/>','<testsuite><testcase name="other"/></testsuite>','<testsuite><testcase name="tests::pass"><skipped/></testcase></testsuite>','<testsuite><testcase name="tests::pass"/><testcase name="tests::pass"/></testsuite>'):
            with self.assertRaises(ValueError):cases.verify(["tests::pass"],dict(fixture=ET.fromstring(xml)))
        self.assertEqual(cases.native_args(["tests::pass"])[-3:],["--","--exact","tests::pass"])

    @unittest.skipUnless(shutil.which("cargo") and (ROOT.parent/"tools/bin/cargo-nextest").exists(),"installed native nextest fixture required")
    def test_native_clean_missing_listed_failure_and_unlisted_failure(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);workspace=root/"project";workspace.mkdir();(workspace/"src").mkdir()
            (workspace/"Cargo.toml").write_text('[package]\nname="zzmarker-cases"\nversion="0.1.0"\nedition="2021"\n')
            (workspace/"Cargo.lock").write_text('version = 3\n[[package]]\nname = "zzmarker-cases"\nversion = "0.1.0"\n')
            (workspace/"src/lib.rs").write_text('#[cfg(test)] mod tests { #[test] fn zzmarker_pass() {} #[test] fn zzmarker_fail() { panic!("zzmarker listed failure in zzmarker_private_note.txt"); } #[test] fn zzmarker_pass_extra() { panic!("zzmarker unlisted failure"); } }')
            path=str(ROOT.parent/"tools/bin")+os.pathsep+os.environ["PATH"]
            for scenario,name,expected in (("clean","tests::zzmarker_pass","passed"),("missing","tests::zzmarker_absent","CI-FAULT"),("listed-failure","tests::zzmarker_fail","TEST-FAILED"),("unlisted-failure","tests::zzmarker_pass","passed"),("chunked-failure-first",["tests::zzmarker_fail","tests::zzmarker_pass"],"TEST-FAILED")):
                with self.subTest(scenario=scenario):
                    state=root/scenario;job=run.Job(state,"batch")
                    job.save("config",dict(roots=dict(core=str(workspace)),cargo_env=dict(PATH=path)))
                    names=name if isinstance(name,list) else [name]
                    p=dict(id="u0001",alias="core",folder=".",package="zzmarker-cases",kind="lib",target="zzmarker_cases",runner="nextest",excluded="",features=[],minutes=1,cases=names)
                    batch=run.Batch(job,[p],time.time()+120)
                    with patch.object(public,"say"), patch.object(cases,"chunks",side_effect=lambda ns: [[n] for n in ns]):
                        batch.nextest([p],["--locked","--offline"],workspace,job.env(),root/"target")
                    value=batch.done["u0001"]
                    self.assertEqual(value["status"] if expected=="passed" else value["code"],expected,str(job.record["errors"]))
                    if expected!="CI-FAULT":
                        self.assertEqual([c["name"] for c in value["case_results"]],names)
                        self.assertEqual(value["tests"],names)
                    self.assertNotIn("GITHUB_STEP_SUMMARY",job.env())

    def test_partial_duplicate_or_unknown_partitions_cannot_omit_cases(self):
        cases.complete_parts("[1,2,3,4,5]",5)
        for value in ("[1]","[1,2,3,4,4]","[1,2,3,4,6]","[true]","null"):
            with self.assertRaises(ValueError):cases.complete_parts(value,5)

    def test_macos_whole_set_and_windows_argument_bounds(self):
        self.assertFalse(cases.enabled("private","macos",["case-clean"]))
        self.assertTrue(cases.enabled("private","windows",[]))
        self.assertTrue(cases.enabled("made-up","linux",["case-clean"]))
        names=["tests::"+"x"*1000+str(i) for i in range(20)]
        groups=list(cases.chunks(names));self.assertEqual(sum(groups,[]),names)
        self.assertTrue(all(sum(len(n.encode())+4 for n in group)<=4096 for group in groups))

    def test_report_fails_if_listed_case_did_not_run(self):
        with tempfile.TemporaryDirectory() as folder:
            job=run.Job(Path(folder),"report")
            job.save("config",dict(case_specs=dict(core={}),started=time.time(),budget=60))
            job.save("share",[dict(id="u0001",cases=["private::case"],excluded="")])
            job.save("results",dict(u0001=dict(status="passed",tests=[])))
            with patch.object(public,"say"),patch.object(public,"summary"):
                self.assertEqual(run.stage_report(job),1)
            self.assertEqual(job.record["case_census"]["expected"],1)
            self.assertEqual(job.record["case_census"]["executed"],0)

    def test_case_identity_stays_in_private_record_not_public_fields(self):
        with tempfile.TemporaryDirectory() as folder:
            job=run.Job(Path(folder),"batch")
            job.save("config",dict(case_specs=dict(core={"private":"list"})))
            with patch.object(public,"say") as say:
                job.problem("CI-FAULT","private::case in private-file.rs","u0001")
            self.assertEqual(say.call_args.kwargs,dict(code="CI-FAULT",**{"class":"CI"}))
            self.assertIn("private::case",job.record["errors"][0]["text"])

    def test_local_repeat_keeps_exact_cases_and_never_broadens(self):
        import why
        program=dict(alias="core",folder=".",kind="test",target="fixture",package="fixture",features=[],cases=["private::case"])
        command=why.repeat(program)
        self.assertIn("--exact private::case",command)
        self.assertIn("--no-tests=fail",command)
        self.assertNotIn("cargo test",command)
