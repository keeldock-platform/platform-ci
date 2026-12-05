"""L4 row authority and pinned cwd must also protect the portable/common execution loop."""

from dataclasses import replace
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

from kit.ci.unit_execution import portable
from kit.ci.unit_execution.tests.factory import replace_plan, setup
from kit.ci.unit_results.matrix import matrix

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import three_platform as owner


class BoundaryTests(unittest.TestCase):
    def test_missing_or_changed_dispatch_row_never_provisions(self):
        with TemporaryDirectory() as directory:
            request, gate, runtime = setup(directory, batch_size=2)
            for row in ({}, dict(request.row, batch_size=1), dict(request.row, slot="b99999")):
                changed = replace(request, row=row)
                result = portable.run(changed, gate, runtime)
                self.assertFalse(result["passed"])
            self.assertEqual(runtime.capture.records, [])
            self.assertNotIn("prepare", runtime.hooks.events)

    def test_every_exact_matrix_row_uses_existing_row_resolver(self):
        with TemporaryDirectory() as directory:
            request, _, _ = setup(directory, count=5)
            for size in (1, 2, 3, 256):
                seen = []
                for row in matrix(request.manifest, batch_size=size)["include"]:
                    changed = replace(request, batch=row["slot"], row=row)
                    seen.extend(slot for slot, _ in portable.entries(changed))
                self.assertEqual(seen, [f"s{i:05d}" for i in range(5)])

    def test_reviewer_cwd_swap_between_captured_commands_never_launches_outside(self):
        with TemporaryDirectory() as directory:
            request, gate, runtime = setup(directory)
            root = Path(directory).resolve()
            outside = root / "outside"
            outside.mkdir()
            script = ("import os,sys,subprocess; from pathlib import Path; "
                      "p=Path('sample'); p.rmdir(); "
                      "subprocess.run(['cmd','/c','mklink','/J',str(p),sys.argv[1]],check=True) "
                      "if os.name=='nt' else p.symlink_to(sys.argv[1],target_is_directory=True)")
            plan = request.manifest.data()["plan"]
            plan["Selected"][0]["Commands"] = [
                dict(cwd=".", argv=[sys.executable, "-c", script, str(outside)]),
                dict(cwd="sample", argv=[sys.executable, "-c",
                                          "from pathlib import Path; Path('escaped').touch()"])]
            request = replace_plan(request, plan)
            gate = replace(gate, manifest_sha256=request.digest, row=request.row)
            runtime.capture = owner.Capture(root / "captured")

            def select(request, runtime):
                slot, entry = portable.entries(request)[0]
                commands = portable.pinned_commands(runtime.project, entry["Commands"])
                return [portable.Work(slot, runtime.budgets[slot], commands, lambda *_: None)]

            result = portable.execute(request, gate, runtime, select)
            self.assertFalse(result["passed"])
            self.assertEqual(len(runtime.capture.records), 1)
            self.assertEqual(runtime.capture.records[0]["exit"], 0)
            self.assertFalse((outside / "escaped").exists())

    def test_cwd_swap_during_prepare_refuses_before_capture(self):
        with TemporaryDirectory() as directory:
            request, gate, runtime = setup(directory)
            source = runtime.project / "sample"
            original = runtime.hooks.prepare

            def prepare(profiles):
                original(profiles)
                source.rename(source.with_name("approved"))
                source.mkdir()

            def select(request, runtime):
                slot, entry = portable.entries(request)[0]
                commands = portable.pinned_commands(runtime.project, entry["Commands"])
                return [portable.Work(slot, runtime.budgets[slot], commands, lambda *_: None)]

            runtime.hooks.prepare = prepare
            result = portable.execute(request, gate, runtime, select)
            self.assertFalse(result["passed"])
            self.assertEqual(runtime.capture.records, [])


if __name__ == "__main__":
    unittest.main()
