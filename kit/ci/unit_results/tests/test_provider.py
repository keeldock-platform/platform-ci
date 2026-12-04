"""Admission needs are observed from exact current provider jobs, never caller booleans."""

import copy
import dataclasses
import unittest
from unittest.mock import patch

from kit.ci.unit_execution import full
from kit.ci.unit_execution.tests.test_full import snapshot
from kit.ci.unit_results import local, matrix, provider
from kit.ci.unit_results.tests import factory


class ProviderTests(unittest.TestCase):
    def test_exact_leaf_jobs_aggregate_and_wrong_or_missing_evidence_fails(self):
        expected = full.compile(snapshot(), factory.identity(), factory.classification())
        identity = expected.data()["identity"]
        authority = local.Authority(identity, 123, {}, full.BATCH_SIZE)
        rows = matrix.matrix(expected, full.BATCH_SIZE)["include"]
        names = ["preflight", "plan", "rollup"] + ["unit-" + row["slot"] for row in rows]
        baseline = [dict(name=name, run_id=int(identity["run_id"]),
                         head_sha=identity["control_sha"], status="completed", conclusion="success")
                    for name in names]
        with patch.object(provider, "jobs", return_value=baseline):
            self.assertEqual(provider.observed_needs(authority, expected), factory.needs(expected))
        variants = [baseline[:-1], baseline + baseline[:1]]
        for key, value in (("head_sha", "f" * 40), ("run_id", 999),
                           ("conclusion", "skipped"), ("conclusion", "cancelled")):
            bad = copy.deepcopy(baseline)
            bad[-1][key] = value
            variants.append(bad)
        for bad in variants:
            with patch.object(provider, "jobs", return_value=bad), self.assertRaises(ValueError):
                provider.observed_needs(authority, expected)

    def test_synthetic_ref_is_separate_from_main_production_identity(self):
        identity = factory.identity()
        authority = local.Authority(identity, 123, {})
        with self.assertRaises(ValueError), patch.object(local, "_api") as api:
            local._run(dataclasses.replace(authority, ref="experiment/ci-unit-l9-1203"))
        api.assert_not_called()
        canary = dataclasses.replace(authority, identity=dict(identity, concern="canary"))
        with self.assertRaises(ValueError), patch.object(local, "_api") as api:
            local._run(canary)
        api.assert_not_called()


if __name__ == "__main__":
    unittest.main()
