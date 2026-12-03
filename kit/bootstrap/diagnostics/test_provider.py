"""The actual legacy proof auditor refuses retired paths and unrelated provider jobs."""

import copy
import contextlib
import io
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "confinement"))
import macos_public_audit as audit
import test_macos_public_audit as fixtures

from . import catalog


class ProviderTests(unittest.TestCase):
    def test_actual_auditor_accepts_only_other_modes_skipped_and_successful_selector(self):
        pages, environment, _, _ = fixtures.audit_fixture()
        key = next(key for key in pages if "/jobs?" in key)
        data, headers = pages[key]
        data = copy.deepcopy(data)
        for row in catalog.INVENTORY:
            if row["mode"] == "macos-capability":
                continue
            for job in row["jobs"]:
                identifier = 1000 + len(data["jobs"])
                data["jobs"].append(dict(
                    id=identifier, name=catalog.job_id(row["mode"], job["id"]),
                    run_id=int(fixtures.RUN_ID), run_attempt=int(fixtures.RUN_ATTEMPT),
                    head_sha=fixtures.CONTROL_SHA, status="completed", conclusion="skipped",
                    check_run_url="https://api.github.com/repos/keeldock-platform/platform-ci/"
                                  "check-runs/" + str(identifier)))
        selector = dict(data["jobs"][-1], id=2000, name="diagnostic-selection",
                        conclusion="success")
        data["jobs"].append(selector)
        data["total_count"] = len(data["jobs"])
        pages[key] = (data, headers)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(audit.run("audit", environment, fixtures.FakeAuditAPI(pages)), 0)
        data["jobs"][-2]["conclusion"] = "success"
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(audit.AuditRefusal):
            audit.run("audit", environment, fixtures.FakeAuditAPI(pages))
        data["jobs"][-2]["conclusion"] = "skipped"
        selector["conclusion"] = "failure"
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(audit.AuditRefusal):
            audit.run("audit", environment, fixtures.FakeAuditAPI(pages))

    def test_retired_workflow_paths_fail_the_actual_run_owner(self):
        for mode in ("macos-capability", "macos-reviewed-build", "macos-cache-proof",
                     "macos-rust-toolchain-smoke"):
            pages, _, _, _ = fixtures.audit_fixture()
            path = "/repos/keeldock-platform/platform-ci/actions/runs/" + fixtures.RUN_ID
            record, headers = pages[path]
            pages[path] = (dict(record, path=catalog.MODES[mode]["old"]), headers)
            api = fixtures.FakeAuditAPI(pages)
            with self.assertRaises(audit.AuditRefusal) as caught:
                audit._validate_run(api, fixtures.RUN_ID, fixtures.RUN_ATTEMPT,
                                    fixtures.CONTROL_SHA, catalog.WORKFLOW)
            self.assertEqual(caught.exception.reason, "run_identity_mismatch")

    def test_retired_or_other_job_names_fail_the_actual_proof_owner(self):
        for name in ("macos-capability", "another-job"):
            pages, environment, _, _ = fixtures.audit_fixture()
            key = next(key for key in pages if "/jobs?" in key)
            data, headers = pages[key]
            data = copy.deepcopy(data)
            data["jobs"][0]["name"] = name
            pages[key] = (data, headers)
            api = fixtures.FakeAuditAPI(pages)
            with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(audit.AuditRefusal):
                audit.run("audit", environment, api)


if __name__ == "__main__":
    unittest.main()
