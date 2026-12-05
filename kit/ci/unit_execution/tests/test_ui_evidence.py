"""D15 UI evidence validation, symlink refusal, budget enforcement and sealed-tar compatibility."""

import io
import json
import os
from pathlib import Path
import tarfile
from tempfile import TemporaryDirectory
import time
import unittest

from kit.ci.unit_execution import ui_evidence
from kit.ci.unit_results import local, manifest


def _pw_report(attachment_path):
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    return json.dumps(dict(
        config=dict(version="1.65.1", projects=[dict(id="chromium", name="chromium")]),
        stats=dict(startTime=now, duration=10, expected=1, skipped=0, unexpected=0, flaky=0),
        errors=[],
        suites=[dict(title="s", specs=[dict(ok=True, tests=[dict(
            projectId="chromium", projectName="chromium",
            expectedStatus="passed", status="expected",
            results=[dict(status="passed", errors=[], retry=0, startTime=now,
                          attachments=[dict(name="actual", contentType="image/png",
                                            path=str(attachment_path))])],
        )])])],
    )).encode()


class UIEvidenceValidationTests(unittest.TestCase):
    def setUp(self):
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name).resolve() / "project"
        self.root.mkdir()
        self.capture = Path(self.directory.name).resolve() / "capture"
        self.capture.mkdir()
        self.window = (time.time() - 2, time.time() + 2)

    def test_playwright_attachments_extracts_fresh_and_refuses_escape_or_stale(self):
        shot = self.root / "artifacts/diff.png"
        shot.parent.mkdir(parents=True)
        shot.write_bytes(b"\x89PNG\r\n\x1a\n")
        found = ui_evidence.playwright_attachments([_pw_report(shot)], self.root, self.window)
        self.assertEqual(found, [shot])

        stale = self.root / "artifacts/old.png"
        stale.write_bytes(b"\x89PNG")
        os.utime(stale, (self.window[0] - 60, self.window[0] - 60))
        with self.assertRaises(ValueError):
            ui_evidence.playwright_attachments([_pw_report(stale)], self.root, self.window)

        outside = self.root.parent / "escape.png"
        outside.write_bytes(b"\x89PNG")
        with self.assertRaises(ValueError):
            ui_evidence.playwright_attachments([_pw_report(outside)], self.root, self.window)

        link = self.root / "artifacts/link.png"
        link.symlink_to(shot)
        with self.assertRaises(ValueError):
            ui_evidence.playwright_attachments([_pw_report(link)], self.root, self.window)

    def test_playwright_output_dirs_finds_declared_and_refuses_escape(self):
        out = self.root / "pkg/.ci-reports/visual-0-artifacts"
        out.mkdir(parents=True)
        entry = dict(Commands=[dict(cwd="pkg", argv=[
            "node", "pw.js", "--output=.ci-reports/visual-0-artifacts"])])
        self.assertEqual(ui_evidence.playwright_output_dirs(entry, self.root), [out])

        bad = dict(Commands=[dict(cwd="pkg", argv=["node", "pw.js", "--output", "../../escape"])])
        with self.assertRaises(ValueError):
            ui_evidence.playwright_output_dirs(bad, self.root)

    def test_validate_comparator_accepts_pass_and_refuses_failures(self):
        path = self.root / "report.json"
        good = dict(schemaVersion=1, pass_flag=True)
        payload = {"schemaVersion": 1, "pass": True, "failedFrames": 0,
                   "notRun": [], "frames": [{"id": "F1", "pass": True}]}
        path.write_text(json.dumps(payload))
        summary = ui_evidence.validate_comparator(path, self.root, self.window)
        self.assertEqual(summary, dict(status="passed", frames=1, failed=0, not_run=0))

        for bad in (
            {**payload, "pass": False},
            {**payload, "failedFrames": 1},
            {**payload, "notRun": [{"id": "F2"}]},
            {**payload, "frames": []},
            {**payload, "frames": [{"id": "F1", "pass": False}]},
        ):
            path.write_text(json.dumps(bad))
            with self.assertRaises(ValueError):
                ui_evidence.validate_comparator(path, self.root, self.window)
        del good

    def test_validate_coverage_accepts_mapped_waived_and_refuses_unmapped(self):
        path = self.root / "coverage.json"
        payload = {"schemaVersion": 1, "errors": [], "rows": [
            {"key": "a", "inScope": True, "status": "MAPPED"},
            {"key": "b", "inScope": True, "status": "WAIVED"},
            {"key": "c", "inScope": False, "status": "OUT OF SCOPE"},
        ]}
        path.write_text(json.dumps(payload))
        summary = ui_evidence.validate_coverage(path, self.root, self.window)
        self.assertEqual(summary, dict(status="passed", mapped=1, waived=1,
                                       unmapped=0, out_of_scope=1))

        for bad in (
            {**payload, "errors": [{"file": "x", "error": "bad"}]},
            {**payload, "rows": [{"key": "a", "inScope": True, "status": "UNMAPPED"}]},
            {**payload, "rows": []},
        ):
            path.write_text(json.dumps(bad))
            with self.assertRaises(ValueError):
                ui_evidence.validate_coverage(path, self.root, self.window)

    def test_archive_bounds_and_local_results_tar_compatibility(self):
        archive = ui_evidence.Archive(self.capture)
        rec = archive.store_bytes("s00000", "playwright/screen.png", b"\x89PNG\r\n\x1a\n")
        self.assertEqual(rec["path"], "ui-evidence/s00000/playwright/screen.png")
        archive.write_manifest("s00000", dict(slot="s00000", proofs=dict(
            interactions=True, visual=True, coverage=True)))

        with self.assertRaises(ValueError):
            archive.store_bytes("../bad", "a.png", b"x")
        with self.assertRaises(ValueError):
            archive.store_bytes("s00000", "../escape.png", b"x")

        # Verify unit_results.local._results accepts a tar containing ui-evidence + unit-results.
        results_payload = manifest.canonical(dict(row=dict(slot="b00000"), results=[]))
        (self.capture / "unit-results.json").write_bytes(results_payload)
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as bundle:
            for item in sorted(self.capture.rglob("*")):
                if item.is_file():
                    bundle.add(item, arcname=item.relative_to(self.capture).as_posix())
        buf.seek(0)
        parsed = local._results(buf)
        self.assertEqual(parsed, dict(row=dict(slot="b00000"), results=[]))


if __name__ == "__main__":
    unittest.main()
