"""Candidate adapter upstream contracts and preservation of full production admission."""

import unittest

from kit.ci.diagnostic import admission as legacy
from kit.ci.unit_results.admission import Evidence, verify
from kit.ci.unit_results.manifest import build
from factory import classification, identity, manifest, needs, plan, results


class AdmissionTests(unittest.TestCase):
    def test_complete_candidate_passes_through_existing_adapter(self):
        expected = manifest()
        evidence = Evidence(expected, results(expected), identity(), expected.sha256)
        legacy.verify_unit_candidate(needs(expected), evidence)
        with self.assertRaises(ValueError):
            legacy.verify(needs(expected))
        self.assertNotIn("sample", repr(evidence))

    def test_every_required_upstream_job_explicitly_succeeds(self):
        expected = manifest()
        evidence = Evidence(expected, results(expected), identity(), expected.sha256)
        for job in needs(expected):
            for outcome in ("skipped", "failure", "cancelled", "", None, "success "):
                upstream = needs(expected)
                upstream[job]["result"] = outcome
                with self.subTest(job=job, outcome=outcome), self.assertRaises(ValueError):
                    verify(upstream, evidence)
            upstream = needs(expected)
            del upstream[job]
            with self.assertRaises(ValueError):
                verify(upstream, evidence)

    def test_no_native_work_can_skip_only_unselected_jobs(self):
        expected = build(plan(platform="web-linux"), identity(), classification("no-native-work"))
        evidence = Evidence(expected, results(expected), identity(), expected.sha256)
        upstream = needs(expected)
        upstream["executor-windows-x64"] = {"result": "skipped"}
        verify(upstream, evidence)
        upstream["executor-web-linux"] = {"result": "skipped"}
        with self.assertRaises(ValueError):
            verify(upstream, evidence)
        with self.assertRaises(ValueError):
            verify(needs(expected), Evidence(expected, [], identity(), expected.sha256))

    def test_docs_only_needs_fresh_nonempty_policy_evidence(self):
        source = plan()
        source["Selected"][0]["Check"] = "lint"
        expected = build(source, identity(), classification("docs-only"))
        verify(needs(expected), Evidence(expected, results(expected), identity(), expected.sha256))
        stale = identity()
        stale["source_sha"] = "f" * 40
        with self.assertRaises(ValueError):
            verify(needs(expected), Evidence(expected, results(expected), stale, expected.sha256))

    def test_extra_job_success_is_not_unselected_test_evidence(self):
        expected = manifest()
        evidence = Evidence(expected, results(expected), identity(), expected.sha256)
        for job in ("arbitrary", "executor-ios-simulator", "executor-web-linux"):
            upstream = needs(expected)
            upstream[job] = {"result": "success"}
            with self.subTest(job=job), self.assertRaises(ValueError):
                verify(upstream, evidence)

    def test_legacy_full_admission_still_requires_every_group(self):
        outputs = {flag: "true" for flag in legacy.FLAGS}
        outputs.update(full="true", targeted="false", label="core")
        upstream = {group: {"result": "success"} for group in legacy.GROUPS}
        upstream["source-selection"] = {"result": "success", "outputs": outputs}
        legacy.verify(upstream)
        upstream[legacy.GROUPS[-1]]["result"] = "skipped"
        with self.assertRaises(ValueError):
            legacy.verify(upstream)


if __name__ == "__main__":
    unittest.main()
