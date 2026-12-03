"""Real Capture regressions for directory replacement before and during launch."""

from dataclasses import replace
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from kit.ci.unit_execution.cwd import bind
from kit.ci.unit_execution.native import run
from kit.ci.unit_execution.tests.factory import replace_plan, setup

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import three_platform as owner


def link(path, target):
    if os.name == "nt":
        subprocess.run(["cmd", "/c", "mklink", "/J", str(path), str(target)],
                       capture_output=True, check=True)
    else:
        path.symlink_to(target, target_is_directory=True)


class CwdTests(unittest.TestCase):
    def test_cwd_replacement_between_commands_refuses(self):
        with TemporaryDirectory() as directory:
            request, gate, runtime = setup(directory, batch_size=2)
            root = Path(directory).resolve()
            outside = root / "outside"
            outside.mkdir()
            plan = request.manifest.data()["plan"]
            script = ("import os,sys,subprocess; from pathlib import Path; "
                      "p=Path('sample'); p.rmdir(); "
                      "subprocess.run(['cmd','/c','mklink','/J',str(p),sys.argv[1]],check=True) "
                      "if os.name=='nt' else p.symlink_to(sys.argv[1],target_is_directory=True)")
            plan["Selected"][0]["Commands"] = [dict(cwd=".", argv=[
                sys.executable, "-c", script, str(outside)])]
            plan["Selected"][1]["Commands"] = [dict(cwd="sample", argv=[
                sys.executable, "-c", "from pathlib import Path; print(Path.cwd())"])]
            request = replace_plan(request, plan)
            gate = replace(gate, manifest_sha256=request.digest)
            runtime.capture = owner.Capture(root / "capture")
            result = run(request, gate, runtime)
            self.assertFalse(result["passed"])
            self.assertEqual(len(runtime.capture.records), 1)
            self.assertEqual(runtime.capture.records[0]["exit"], 0)
            self.assertFalse((runtime.capture.directory / "1.stdout").exists())

    def test_directory_parent_or_root_replacement_refuses_even_without_symlinks(self):
        for component in ("sample", "project", "container"):
            with self.subTest(component=component), TemporaryDirectory() as directory:
                root = Path(directory).resolve() / "container"
                project = root / "project"
                (project / "sample").mkdir(parents=True)
                bound = bind(project, Path("sample"))
                target = project / "sample" if component == "sample" else project
                target = root if component == "container" else target
                target.rename(target.with_name(target.name + "-old"))
                target.mkdir()
                with self.assertRaises((ValueError, OSError)), bound.pin():
                    self.fail("replaced directory reached launch")

    def test_symlink_or_junction_root_and_parent_replacement_refuse(self):
        for component in ("sample", "project", "container"):
            with self.subTest(component=component), TemporaryDirectory() as directory:
                root = Path(directory).resolve() / "container"
                project = root / "project"
                (project / "sample").mkdir(parents=True)
                bound = bind(project, Path("sample"))
                target = project / "sample" if component == "sample" else project
                target = root if component == "container" else target
                old = target.with_name(target.name + "-old")
                target.rename(old)
                link(target, old)
                with self.assertRaises((ValueError, OSError)), bound.pin():
                    self.fail("replaced directory reached launch")

    def test_launch_remains_bound_when_name_is_replaced_after_last_check(self):
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            project, outside = root / "project", root / "outside"
            project.mkdir()
            outside.mkdir()
            bound = bind(project, Path("."))
            capture = owner.Capture(root / "capture")
            old = root / "approved"
            with bound.pin() as cwd:
                if os.name == "nt":
                    with self.assertRaises(OSError):
                        project.rename(old)
                else:
                    project.rename(old)
                    link(project, outside)
                output = capture.run([sys.executable, "-c",
                                      "from pathlib import Path; print(Path.cwd())"], cwd)
            expected = project if os.name == "nt" else old
            self.assertEqual(output.decode().strip(), str(expected))
            self.assertTrue(capture.records[0]["cleanup_complete"])


if __name__ == "__main__":
    unittest.main()
