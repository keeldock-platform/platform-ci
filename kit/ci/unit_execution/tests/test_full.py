"""Full-only composition retains every canonical command and fails closed on missing work."""

import copy
import unittest

from kit.ci.unit_execution import full
from kit.ci.unit_execution.tests import test_venues
from kit.ci.unit_results import manifest, matrix
from kit.ci.unit_results.tests import factory


def snapshot():
    plan = test_venues.VenueTests().source().data()["plan"]
    shared = copy.deepcopy(plan["Selected"][0])
    shared.update(Unit="sample-policy", ID="sample-policy-lint", Check="lint")
    plan["Selected"].append(shared)
    units = []
    for name in ("sample-native", "sample-policy"):
        entries = [entry for entry in plan["Selected"] if entry["Unit"] == name]
        platforms = sorted({entry["Platform"] for entry in entries})
        units.append(dict(id=name, platforms=platforms, timeout_seconds=30,
                          checks={entries[0]["Check"]: dict(platforms=platforms)}))
    return dict(plan=plan, catalogue=units, origins={},
                shared={"sample": dict(units=[units[1]])})


class FullTests(unittest.TestCase):
    def test_full_campaign_retains_commands_and_shared_runs_once(self):
        source = snapshot()
        expected = full.compile(source, factory.identity(), factory.classification())
        repeated = full.compile(source, factory.identity(), factory.classification())
        self.assertEqual(expected.payload, repeated.payload)
        entries = expected.data()["plan"]["Selected"]
        self.assertEqual(len(entries), 13)
        for entry in entries:
            original = next(value for value in source["plan"]["Selected"]
                            if value["ID"] == entry["ID"])
            self.assertEqual(entry["Commands"], original["Commands"])
        rows = full.partitions(expected)
        self.assertEqual(len(rows["shared"]["include"]), 1)
        resolved = [item for family in rows.values() for row in family["include"]
                    for item in matrix.resolve_row(expected, row, expected.sha256)]
        self.assertEqual(len({slot for slot, _ in resolved}), len(entries))
        self.assertEqual(sum(entry["Execution"] == "shared" for entry in entries), 1)

    def test_missing_shared_or_unknown_catalogue_refuses(self):
        source = snapshot()
        for change in (lambda value: value.update(shared={}),
                       lambda value: value["plan"]["Selected"].pop(),
                       lambda value: value["catalogue"].pop()):
            bad = copy.deepcopy(source)
            change(bad)
            with self.assertRaises(ValueError):
                full.compile(bad, factory.identity(), factory.classification())
        for classification in (None, {}, factory.classification("docs-only")):
            with self.assertRaises(ValueError):
                full.compile(source, factory.identity(), classification)

    def test_donor_count_batches_preserve_all_work_and_declared_timeouts(self):
        source = factory.plan(3)
        source["Packing"] = dict(version=2, budget="existing-source-job-deadline")
        for entry in source["Selected"]:
            entry.update(Venue="linux", Execution="native", BudgetSeconds=2000)
        expected = manifest.build(source, factory.identity(), factory.classification())
        rows = matrix.matrix(expected, 2)["include"]
        self.assertEqual(len(rows), 2)
        self.assertEqual([len(matrix.resolve_row(expected, row, expected.sha256))
                          for row in rows], [2, 1])
        source["Selected"][0]["BudgetSeconds"] = 21600
        expected = manifest.build(source, factory.identity(), factory.classification())
        self.assertEqual(len(matrix.matrix(expected, 256)["include"]), 1)
        self.assertEqual(matrix.resolve_row(expected, matrix.matrix(expected, 256)["include"][0],
                                           expected.sha256)[0][1]["BudgetSeconds"], 21600)


if __name__ == "__main__":
    unittest.main()
