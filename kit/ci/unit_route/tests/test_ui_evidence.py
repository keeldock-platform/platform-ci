"""End-to-end route tests for D15 UI evidence on web-linux slots."""

import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import production_profile
from test_production_profile import browser_report

from kit.ci.unit_execution import declared
from kit.ci.unit_execution.policy import Budget
from kit.ci.unit_execution.tests.factory import replace_plan, setup
from kit.ci.unit_results.matrix import matrix
from kit.ci.unit_route import ui_evidence


COMPARE_STUB = """
import json, os, pathlib, sys
root = pathlib.Path(os.environ["DESIGN_CONTRACT_EVIDENCE_ROOT"]) / "dialogs"
root.mkdir(parents=True, exist_ok=True)
fail = os.environ.get("STUB_COMPARE_FAIL") == "1"
(root / "O08--light--dialogs-diff.png").write_bytes(b"\\x89PNG\\r\\n\\x1a\\n")
report = {
    "schemaVersion": 1,
    "feature": "dialogs",
    "pass": not fail,
    "failedFrames": 1 if fail else 0,
    "notRun": [],
    "frames": [{"id": "O08", "pass": not fail}],
}
(root / "report.json").write_text(json.dumps(report))
(root / "summary.md").write_text("# summary\\n")
raise SystemExit(1 if fail else 0)
"""

COVERAGE_STUB = """
import json, os, pathlib, sys
out = pathlib.Path(sys.argv[sys.argv.index("--report") + 1])
out.mkdir(parents=True, exist_ok=True)
fail = os.environ.get("STUB_COVERAGE_FAIL") == "1"
counter = pathlib.Path(os.environ["STUB_COVERAGE_COUNTER"])
counter.write_text(str(int(counter.read_text()) + 1 if counter.exists() else 1))
data = {
    "schemaVersion": 1,
    "errors": [],
    "rows": [{"key": "14-overlays/O08/light/default", "inScope": True,
              "status": "UNMAPPED" if fail else "MAPPED"}],
}
(out / "coverage.json").write_text(json.dumps(data))
(out / "coverage.md").write_text("# coverage\\n")
raise SystemExit(1 if fail else 0)
"""


class RouteCapture:
    """Minimal capture adapter executing real Python stub scripts privately."""

    def __init__(self, base):
        self.directory = base / "capture"
        self.test_root = base / "private/test-root"
        self.directory.mkdir(parents=True, exist_ok=True)
        self.test_root.mkdir(parents=True, exist_ok=True)
        self.environment = {}
        self.records = []
        self.deadline = time.monotonic() + 300
        self.on_run = None

    def run(self, argv, cwd, timeout=None):
        self.records.append(dict(argv=list(argv), cwd=str(cwd), exit=0))
        if self.on_run is not None:
            result = self.on_run(argv, cwd)
            if result is not None:
                return result
        import subprocess
        env = dict(os.environ, **self.environment)
        proc = subprocess.run(argv, cwd=str(cwd), env=env, capture_output=True, timeout=30)
        self.records[-1]["exit"] = proc.returncode
        if proc.returncode != 0:
            raise AssertionError("command-failed")
        return proc.stdout


class UIEvidenceRouteTests(unittest.TestCase):
    def setUp(self):
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.base = Path(self.directory.name).resolve()
        work = self.base / "work"
        work.mkdir()
        self.request, self.gate, self.runtime = setup(str(work), 1)
        self.project = self.runtime.project
        self.capture = RouteCapture(self.base)
        self.runtime.capture = self.capture
        self.counter = self.base / "coverage-count.txt"
        self.capture.environment["STUB_COVERAGE_COUNTER"] = str(self.counter)

        # Install local design-contract stubs inside the test project tree.
        dc = self.project / "tools/design-contract"
        dc.mkdir(parents=True)
        (dc / "compare").write_text(COMPARE_STUB)
        (dc / "coverage").write_text(COVERAGE_STUB)
        scope = self.project / "design-contract/scope.json"
        scope.parent.mkdir(parents=True)
        scope.write_text('{"schemaVersion": 1}')

    def _wire_slot(self, check_name="visual", with_mapping=True, write_shot=True):
        pkg = self.project / "sample"
        (pkg / "tests").mkdir(parents=True, exist_ok=True)
        if with_mapping:
            (pkg / "tests/design-contract.json").write_text('{"schemaVersion": 1, "frames": []}')
        plan = self.request.manifest.data()["plan"]
        entry = plan["Selected"][0]
        entry.update(Platform="web-linux", Variant="chromium", Check=check_name)
        entry["Commands"] = [dict(cwd="sample", argv=[
            "node", "pw.js", "--project=chromium", "--reporter=json",
            "--output=.ci-reports/visual-0-artifacts"])]
        request = replace_plan(self.request, plan)
        row = matrix(request.manifest, batch_size=256)["include"][0]
        request = request.__class__(request.manifest, request.identity, request.digest,
                                    row["slot"], row["platform"], dict(row))
        gate = self.gate.__class__(self.gate.identity, request.digest,
                                   self.gate.outcomes, dict(row))
        self.runtime.budgets["s00000"] = Budget(60, profile="browser")

        def on_run(argv, cwd):
            if argv[:2] != ["node", "pw.js"]:
                return None
            out = Path(cwd) / ".ci-reports/visual-0-artifacts"
            out.mkdir(parents=True, exist_ok=True)
            report = browser_report({"chromium": "passed"})
            if write_shot:
                shot = out / "screen.png"
                shot.write_bytes(b"\x89PNG\r\n\x1a\n")
                test_res = report["suites"][0]["specs"][0]["tests"][0]["results"][0]
                test_res["attachments"] = [dict(name="actual", contentType="image/png",
                                                path=str(shot))]
            (Path(cwd) / ".ci-reports/visual-0.json").write_text(json.dumps(report))
            return b""

        self.capture.on_run = on_run
        snapshot = dict(
            catalogue=[dict(id=entry["Unit"], checks={check_name: dict(
                paths=["sample/**"],
                reports=["sample/.ci-reports/visual-0.json"],
                variants=[dict(id="chromium", axes=dict(browser="chromium"))],
            )})],
            origins={entry["Unit"]: str(self.project)},
        )
        collector = ui_evidence.Collector(self.capture, self.base, self.project,
                                          node=sys.executable)
        reports = declared.Reports(None, dict(sources={"sample": dict(Root=str(self.project))}),
                                   snapshot, production_profile, collector)
        return request, gate, reports

    def test_full_d15_ui_slot_runs_playwright_comparator_and_coverage_and_seals_manifest(self):
        request, gate, reports = self._wire_slot("visual", with_mapping=True, write_shot=True)
        result = declared.run(request, gate, self.runtime, reports)
        self.assertTrue(result["passed"])
        ev = self.capture.directory / "ui-evidence/s00000"
        data = json.loads((ev / "manifest.json").read_text())
        self.assertEqual(data["proofs"], dict(interactions=True, visual=True, coverage=True))
        self.assertEqual(data["comparator"]["status"], "passed")
        self.assertEqual(data["coverage"]["status"], "passed")
        self.assertTrue((ev / "playwright/report-0.json").is_file())
        self.assertTrue((ev / "comparator/dialogs/O08--light--dialogs-diff.png").is_file())
        self.assertTrue((ev / "coverage/coverage.json").is_file())
        self.assertEqual(self.counter.read_text(), "1")

    def test_comparator_failure_records_diagnostic_and_seals_diff_evidence(self):
        self.capture.environment["STUB_COMPARE_FAIL"] = "1"
        request, gate, reports = self._wire_slot("visual", with_mapping=True, write_shot=True)
        result = declared.run(request, gate, self.runtime, reports)
        self.assertTrue(result["passed"])
        ev = self.capture.directory / "ui-evidence/s00000"
        data = json.loads((ev / "manifest.json").read_text())
        self.assertEqual(data["comparator"], dict(status="diagnostic-fail", frames=1, failed=1,
                                                  not_run=0))
        self.assertEqual(data["coverage"]["status"], "passed")
        self.assertTrue((ev / "comparator/dialogs/report.json").is_file())
        self.assertTrue((ev / "comparator/dialogs/O08--light--dialogs-diff.png").is_file())

    def test_comparator_failure_blocks_slot_when_strict(self):
        self.capture.environment["STUB_COMPARE_FAIL"] = "1"
        request, gate, reports = self._wire_slot("visual", with_mapping=True, write_shot=True)
        reports.ui_evidence.comparator_blocking = True
        result = declared.run(request, gate, self.runtime, reports)
        self.assertFalse(result["passed"])
        ev = self.capture.directory / "ui-evidence/s00000"
        self.assertTrue((ev / "comparator/dialogs/report.json").is_file())
        self.assertTrue((ev / "comparator/dialogs/O08--light--dialogs-diff.png").is_file())

    def test_coverage_failure_blocks_slot_and_still_seals_coverage_report(self):
        self.capture.environment["STUB_COVERAGE_FAIL"] = "1"
        request, gate, reports = self._wire_slot("visual", with_mapping=True, write_shot=True)
        result = declared.run(request, gate, self.runtime, reports)
        self.assertFalse(result["passed"])
        ev = self.capture.directory / "ui-evidence/s00000"
        self.assertTrue((ev / "coverage/coverage.json").is_file())

    def test_visual_without_mapping_requires_visual_artifact(self):
        request, gate, reports = self._wire_slot("visual", with_mapping=False, write_shot=False)
        self.assertFalse(declared.run(request, gate, self.runtime, reports)["passed"])

        request, gate, reports = self._wire_slot("visual", with_mapping=False, write_shot=True)
        self.assertTrue(declared.run(request, gate, self.runtime, reports)["passed"])

    def test_find_mapping_refuses_ambiguous_or_symlinked_mappings(self):
        a = self.project / "a/tests/design-contract.json"
        b = self.project / "b/tests/design-contract.json"
        a.parent.mkdir(parents=True)
        b.parent.mkdir(parents=True)
        a.write_text("{}")
        b.write_text("{}")
        with self.assertRaises(ValueError):
            ui_evidence.find_mapping(self.project, dict(paths=["a/**", "b/**"]), dict(Commands=[]))
        b.unlink()
        b.symlink_to(a)
        with self.assertRaises(ValueError):
            ui_evidence.find_mapping(self.project, dict(paths=["b/**"]), dict(Commands=[]))

    def test_non_ui_check_and_coverage_caching_across_slots(self):
        request, gate, reports = self._wire_slot("unit", with_mapping=False, write_shot=False)
        self.assertTrue(declared.run(request, gate, self.runtime, reports)["passed"])
        self.assertFalse((self.capture.directory / "ui-evidence").exists())

        request, gate, reports = self._wire_slot("visual", with_mapping=True, write_shot=True)
        collector = reports.ui_evidence
        self.assertTrue(declared.run(request, gate, self.runtime, reports)["passed"])
        self.assertEqual(self.counter.read_text(), "1")
        # Second invocation on the same job reuses the cached coverage run.
        reports2 = declared.Reports(None, reports.plan_request, reports.snapshot,
                                    production_profile, collector)
        self.assertTrue(declared.run(request, gate, self.runtime, reports2)["passed"])
        self.assertEqual(self.counter.read_text(), "1")

    def test_real_capture_allows_comparator_env_within_test_root(self):
        from kit.ci import three_platform
        real_capture = three_platform.Capture(self.base / "real-capture")
        collector = ui_evidence.Collector(real_capture, self.base, self.project,
                                          node=sys.executable)
        compare_tool = self.project / "tools/design-contract/compare"
        summary, files = collector._run_comparator(
            "s00000", self.project, "sample/tests/design-contract.json", compare_tool)
        self.assertEqual(summary["status"], "passed")
        self.assertTrue(any(f["path"].endswith("report.json") for f in files))
        self.assertNotIn("DESIGN_CONTRACT_EVIDENCE_ROOT", real_capture.environment)
        real_capture.environment["DESIGN_CONTRACT_EVIDENCE_ROOT"] = str(self.base / "outside")
        with self.assertRaises(AssertionError):
            real_capture.run([sys.executable, "-c", "pass"], self.project)

    def test_loopback_server_uses_clean_environment_and_closes_on_terminate_error(self):
        from unittest.mock import patch
        app = self.project / "runtime/apps/shell-prototype-web"
        vite = self.project / "runtime/node_modules/vite/bin/vite.js"
        app.mkdir(parents=True)
        vite.parent.mkdir(parents=True)
        vite.write_text("# stub\n")
        seen_env = {}
        closed = []

        class _Owned:
            process = type("P", (), {"poll": staticmethod(lambda: None)})()

            def terminate(self):
                raise RuntimeError("terminate-failed")

            def close(self):
                closed.append(True)

        def fake_start(argv, cwd, env, **kwargs):
            seen_env.update(env)
            return _Owned()

        leaked = dict(GITHUB_OUTPUT="/tmp/out", GITHUB_STEP_SUMMARY="/tmp/sum",
                      ACTIONS_RUNTIME_TOKEN="secret-tok", SOURCE_READ_01="secret-pat")
        collector = ui_evidence.Collector(self.capture, self.base, self.project,
                                          node=sys.executable)
        compare_tool = self.project / "tools/design-contract/compare"
        with (patch.dict(os.environ, leaked),
              patch.object(ui_evidence.process_ownership, "start", side_effect=fake_start),
              patch.object(ui_evidence, "_wait_http")):
            with self.assertRaisesRegex(RuntimeError, "terminate-failed"):
                collector._run_comparator(
                    "s00000", self.project, "sample/tests/design-contract.json", compare_tool)
        for forbidden in leaked:
            self.assertNotIn(forbidden, seen_env)
        self.assertEqual(closed, [True])

    def test_large_coverage_report_validates_and_seals_compact_summary(self):
        from unittest.mock import patch
        collector = ui_evidence.Collector(self.capture, self.base, self.project,
                                          node=sys.executable)
        staging = collector._staging("s00000", "coverage")
        payload = json.dumps({"schemaVersion": 1, "errors": [], "rows": [
            {"key": "a", "inScope": True, "status": "MAPPED"},
        ], "pad": "x" * 2048})
        (staging / "coverage.json").write_text(payload)
        (staging / "summary.md").write_text("# coverage\n")
        with (patch.object(ui_evidence, "MAX_FILE_BYTES", 512),
              patch("kit.ci.unit_execution.ui_evidence.MAX_FILE_BYTES", 512)):
            summary = ui_evidence.validate_coverage(
                staging / "coverage.json", staging, (0, 10**12))
            self.assertEqual(summary, dict(status="passed", mapped=1, waived=0,
                                           unmapped=0, out_of_scope=0))
            files = collector._collect_coverage_dir("s00000", staging, summary)
        paths = [record["path"] for record in files]
        self.assertIn("ui-evidence/s00000/coverage/summary.md", paths)
        self.assertIn("ui-evidence/s00000/coverage/coverage-summary.json", paths)
        self.assertNotIn("ui-evidence/s00000/coverage/coverage.json", paths)
        sealed = json.loads(
            (self.capture.directory / "ui-evidence/s00000/coverage/coverage-summary.json")
            .read_text())
        self.assertEqual(sealed["mapped"], 1)
        self.assertEqual(sealed["report_bytes"], len(payload))


if __name__ == "__main__":
    unittest.main()
