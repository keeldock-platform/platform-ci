import json
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import types
import runner
import os

class WorkspaceTests(unittest.TestCase):
    def test_fetch_all_scopes_before_offline_census(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);roots={'core':root/'core','tools':root/'tools'}
            areas={f'a{i+1:02d}':dict(alias=a,workspace=w) for i,(a,w) in enumerate((('core','.'),('core','ui'),('tools','.'),('tools','ui')))}
            events=[]
            with patch.dict(os.environ,{'KD_STATE':str(root/'state'),'KD_SYSTEM':'linux','KD_SOURCE':'made-up'},clear=True), patch.object(runner.seal,'redirect'), patch.object(runner.seal,'reserve'), patch.object(runner.guard,'guard'), patch.object(runner.madeup,'build',return_value=({},dict(core='a'*40,tools='b'*40))), patch.object(runner.acquire,'receive',side_effect=[(roots[a],roots[a],'https://github.com/example/'+a) for a in ('core','tools')]), patch.object(runner,'load_areas',return_value=areas), patch.object(runner,'_ensure_toolchain'), patch.object(runner,'_fetch_deps',side_effect=lambda r,*a:events.append(('fetch',r))), patch.object(runner,'check_coverage',side_effect=lambda *a:(events.append(('census',None)), ({},{},{}))[1]), patch.object(runner,'select',return_value=([],[])), patch.object(runner.seal,'say'), patch.object(runner.seal,'summary',return_value='digest'), patch.object(runner.seal,'seal_safe',return_value=root/'diag.age'):
                self.assertEqual(runner.run_job(),1)
            self.assertEqual({v for k,v in events if k=='fetch'},{r/w for r in roots.values() for w in ('.','ui')})
            self.assertEqual([k for k,v in events],['fetch']*4+['census'])

    def test_missing_workspace_and_empty_cases_are_red(self):
        with tempfile.TemporaryDirectory() as td:
            r=Path(td)
            (r/'Cargo.toml').write_text('[workspace]\nmembers=[]\n')
            (r/'ui').mkdir()
            (r/'ui/Cargo.toml').write_text('[workspace]\nmembers=[]\n')
            data=dict(schema=1,areas={'a01':dict(packages=['root'])})
            p=r/'.ci-areas.json';p.write_text(json.dumps(data))
            with self.assertRaises(ValueError):runner.load_areas({'core':r})
            data['workspaces']=['.','ui'];data['areas']['a02']=dict(packages=['app'],workspace='ui',features=['gpui-fast','jq'],no_default_features=True)
            (r/"rust-toolchain.toml").write_text("[toolchain]\nchannel=\"stable\"\n")
            data["workspace_inventory"]={}
            for w in (".","ui"):
                (r/w/"Cargo.lock").write_text("version = 4\n")
                data["workspace_inventory"][w]=dict(decision="include",reason="test workspace",toolchain_path="rust-toolchain.toml",manifest_sha256=hashlib.sha256((r/w/"Cargo.toml").read_bytes()).hexdigest(),lock_sha256=hashlib.sha256((r/w/"Cargo.lock").read_bytes()).hexdigest(),toolchain_sha256=hashlib.sha256((r/"rust-toolchain.toml").read_bytes()).hexdigest())
            p.write_text(json.dumps(data));a=runner.load_areas({'core':r})
            with self.assertRaises(LookupError):runner.select('cases',[],'linux',a,{}, {'core':r},{})
            (r/'ui/Cargo.toml').unlink()
            with self.assertRaises(ValueError):runner.load_areas({'core':r})

    def test_metadata_visits_both_workspaces_and_preserves_feature_profile(self):
        with tempfile.TemporaryDirectory() as td:
            r=Path(td);a={'a01':dict(alias='core',workspace='.',packages=['root']), 'a02':dict(alias='core',workspace='ui',packages=['app'])}
            calls=[]
            def metadata(cmd,**kw):
                calls.append(kw['cwd']);name='app' if kw['cwd'].name=='ui' else 'root'
                return types.SimpleNamespace(returncode=0,stdout=json.dumps({'packages':[dict(name=name,manifest_path=str(kw['cwd']/'Cargo.toml'))]}))
            with patch.object(runner.subprocess,'run',side_effect=metadata):
                dirs,_,_=runner.check_coverage({'core':r},a,{})
            self.assertEqual(set(calls),{r,r/'ui'});self.assertEqual(set(dirs),{'root','app'})
            spec=dict(packages=['app'],features=['gpui-fast','jq'],no_default_features=True,cases={'linux':[dict(package='app',kind='lib',target='app',names=['one'])]},failed=[])
            seen=[]
            def run(cmd,*args):seen.append(cmd);return (101,'')
            (r/'a02-0.stderr').write_text('compile error');(r/'a02-0.stdout').write_text('')
            with patch.object(runner.seal,'run',side_effect=run):runner._run_area('a02',spec,r/'ui','cases','linux',{},r/'cfg',r,9e9,r,dict(errors=[],cases=[]))
            self.assertIn('--no-default-features',seen[0]);self.assertIn('gpui-fast,jq',seen[0]);self.assertIn('--exact',seen[0])
