"""Two-organisation candidate validation and refusal through the real result adapters."""

import copy
from dataclasses import replace
import unittest

from kit.ci.callers.validate import validate
from kit.ci.callers.tests.factory import callers, candidate


class ValidationTests(unittest.TestCase):
    def test_same_plan_and_opaque_matrix_across_organisations(self):
        rows = [validate(*candidate(caller)) for caller in callers()]
        self.assertEqual(rows[0], rows[1])
        self.assertEqual(len(rows[0]["include"]), 2)
        self.assertEqual(set(rows[0]["include"][0]), {"slot", "platform", "batch_size"})
        self.assertEqual(rows[0]["include"][0]["batch_size"], 1)

    def test_context_refusals_in_both_organisations(self):
        bad = {"repository": "other/sample-ci", "repository_id": "999",
               "ref": "refs/heads/feature", "workflow_sha": "0" * 40,
               "workflow_ref": "other/sample-ci/.github/workflows/source-ci.yml@refs/heads/main",
               "run_id": "457", "attempt": 2, "event_name": "pull_request", "fork": True,
               "ACTIONS_STEP_DEBUG": "true", "ACTIONS_RUNNER_DEBUG": "true", "RUNNER_DEBUG": "1"}
        for caller in callers():
            for field, value in bad.items():
                with self.subTest(caller=caller["repository"], field=field):
                    context, authority, evidence, needs = candidate(caller)
                    context[field] = value
                    with self.assertRaises(ValueError):
                        validate(context, authority, evidence, needs)

    def test_boundary_failures_never_become_complete_results(self):
        for caller in callers():
            for phase in ("acquire", "capture", "seal", "shared", "executor-linux-debian"):
                for outcome in ("failure", "cancelled", "skipped", None):
                    context, authority, evidence, needs = candidate(caller)
                    needs[phase] = {"result": outcome}
                    with self.subTest(phase=phase, outcome=outcome), self.assertRaises(ValueError):
                        validate(context, authority, evidence, needs)

    def test_missing_boundary_refuses(self):
        for phase in ("acquire", "capture", "seal"):
            context, authority, evidence, needs = candidate(callers()[0])
            del needs[phase]
            with self.assertRaises(ValueError):
                validate(context, authority, evidence, needs)

    def test_missing_duplicate_stale_and_wrong_generation_results_refuse(self):
        for corruption in ("missing", "duplicate", "stale", "kit", "source"):
            context, authority, evidence, needs = candidate(callers()[0])
            records = copy.deepcopy(evidence.results)
            if corruption == "missing":
                records.pop()
            elif corruption == "duplicate":
                records[1] = copy.deepcopy(records[0])
            elif corruption == "stale":
                records[0]["identity"]["attempt"] = 2
            else:
                key = "kit_sha" if corruption == "kit" else "source_sha"
                records[0]["identity"][key] = "0" * 40
            with self.subTest(corruption=corruption), self.assertRaises(ValueError):
                validate(context, authority, replace(evidence, results=records), needs)

    def test_foreign_organisation_evidence_refuses(self):
        context, authority, _, needs = candidate(callers()[0])
        evidence = candidate(callers()[1])[2]
        with self.assertRaises(ValueError):
            validate(context, authority, evidence, needs)

    def test_source_policy_is_required_at_the_entry_point(self):
        context, authority, evidence, needs = candidate(callers()[0])
        for sources in (None, replace(authority.sources, caller_environment=""),
                        replace(authority.sources, available=frozenset())):
            with self.subTest(sources=sources), self.assertRaises(ValueError):
                validate(context, replace(authority, sources=sources), evidence, needs)

    def test_unit_entry_refuses_unreconciled_legacy_kit_identity(self):
        from kit.ci.callers.validate import COMPATIBILITY

        context, authority, evidence, needs = candidate(callers()[0])
        identity = dict(authority.identity, kit_sha=COMPATIBILITY["transport_sha"])
        with self.assertRaisesRegex(ValueError, "caller-kit-generation"):
            validate(context, replace(authority, identity=identity),
                     replace(evidence, identity=identity), needs)


if __name__ == "__main__":
    unittest.main()
