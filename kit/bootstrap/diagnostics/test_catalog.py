"""Consolidation cannot erase proof steps or broaden provider identities."""

import copy
import hashlib
import json
from pathlib import Path
import sys
import subprocess
import textwrap
import unittest

from . import catalog


class PreservationTests(unittest.TestCase):
    def test_actual_selector_refuses_unknown_input_and_untrusted_control_before_any_proof(self):
        _, jobs = catalog.blocks(catalog.render())
        script = textwrap.dedent(jobs["diagnostic-selection"].split("run: |\n", 1)[1])
        environment = dict(GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_REF="refs/heads/main",
                           GITHUB_REPOSITORY="keeldock-platform/platform-ci",
                           GITHUB_SERVER_URL="https://github.com")
        for mode in catalog.MODES:
            result = subprocess.run(["/bin/bash", "-c", script], timeout=5,
                                    env=dict(environment, DIAGNOSTIC=mode), capture_output=True)
            self.assertEqual(result.returncode, 0)
        invalid = (dict(DIAGNOSTIC="unknown"), dict(GITHUB_EVENT_NAME="pull_request"),
                   dict(GITHUB_REF="refs/heads/other"), dict(GITHUB_REPOSITORY="sample/other"))
        for change in invalid:
            result = subprocess.run(["/bin/bash", "-c", script], timeout=5,
                                    env=dict(environment, DIAGNOSTIC="macos-cache-proof", **change)
                                    if "DIAGNOSTIC" not in change else dict(environment, **change),
                                    capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout + result.stderr, b"")

    def test_legacy_source_admission_workflows_remain_byte_identical(self):
        legacy = json.loads(Path(__file__).with_name("legacy.json").read_text())
        self.assertIn(".github/workflows/core-three-platform.yml", legacy)
        for path, digest in legacy.items():
            self.assertEqual(hashlib.sha256((catalog.ROOT / path).read_bytes()).hexdigest(), digest)

    def test_production_policy_retains_original_enforcers_and_refuses_old_templates(self):
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
        import policy
        text = catalog.render()
        kinds = policy.SHARED_WORKFLOW_KINDS | set(policy.WORKFLOW_KIND_LANES)
        for mode in set(catalog.MODES) & kinds:
            self.assertTrue(policy.validate_workflow_text(text, "platform", mode))
            with self.assertRaises(policy.PolicyError):
                policy.validate_workflow_text(catalog.original(mode), "platform", mode)
            with self.assertRaises(policy.PolicyError):
                policy.validate_workflow_text(text, "connect", mode)

    def test_every_archived_proof_is_still_in_the_exact_composition(self):
        text = catalog.render()
        self.assertEqual((catalog.ROOT / catalog.WORKFLOW).read_text(), text)
        _, actual = catalog.blocks(text)
        expected = {"diagnostic-selection"}
        for row in catalog.INVENTORY:
            source = catalog.original(row["mode"])
            _, jobs = catalog.blocks(source)
            self.assertEqual(catalog.recover(text, row["mode"]), source)
            for job in row["jobs"]:
                identity = catalog.job_id(row["mode"], job["id"])
                expected.add(identity)
                self.assertEqual(actual[identity].strip(),
                                 catalog.compose_job(row, job, jobs[job["id"]]).strip())
        self.assertEqual(set(actual), expected)

    def test_deleted_or_mutated_proof_and_archived_route_refuse(self):
        text = catalog.render()
        changed = text.replace("runs-on: ubuntu-24.04", "runs-on: ubuntu-latest", 1)
        for mode in catalog.MODES:
            with self.assertRaises(ValueError):
                catalog.recover(changed, mode)
            with self.assertRaises(ValueError):
                catalog.recover(catalog.original(mode), mode)
            name = catalog.job_id(mode, catalog.MODES[mode]["jobs"][0]["id"])
            catalog.require_identity(catalog.WORKFLOW, mode, name)
            if catalog.MODES[mode]["old"] != catalog.WORKFLOW:
                with self.assertRaises(ValueError):
                    catalog.require_identity(catalog.MODES[mode]["old"], mode, name)
            with self.assertRaises(ValueError):
                catalog.require_identity(catalog.WORKFLOW, mode, "some-other-job")

    def test_only_exact_foreign_skipped_jobs_can_coexist_with_the_proof(self):
        mode = "macos-cache-proof"
        binding = dict(run_id=123, run_attempt=1, head_sha="a" * 40)
        own = [dict(name=catalog.job_id(mode, job["id"]))
               for job in catalog.MODES[mode]["jobs"]]
        skipped = dict(binding, name="appium-ci--appium-matrix", status="completed",
                       conclusion="skipped")
        self.assertEqual(catalog.selected_jobs(own + [skipped], mode, binding), own)
        for change in (dict(conclusion="success"), dict(name="unknown"), dict(run_attempt=2)):
            wrong = copy.deepcopy(skipped)
            wrong.update(change)
            with self.assertRaises(ValueError):
                catalog.selected_jobs(own + [wrong], mode, binding)
        with self.assertRaises(ValueError):
            catalog.selected_jobs(own + [skipped, skipped], mode, binding)


if __name__ == "__main__":
    unittest.main()
