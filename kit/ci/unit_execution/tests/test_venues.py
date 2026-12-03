"""Full venue expansion retains all12 obligations with distinct private work bindings."""

import copy
import unittest

from kit.ci.machines.catalog import FULL
from kit.ci.unit_execution.venues import expand
from kit.ci.unit_results import manifest, matrix
from kit.ci.unit_results.tests import factory


class VenueTests(unittest.TestCase):
    def source(self):
        platforms = ("linux-debian", "linux-arch", "windows-x64", "windows-arm64",
                     "macos-arm64", "macos-x64", "ios-simulator", "android-emulator")
        plan = factory.plan(len(platforms))
        for entry, platform in zip(plan["Selected"], platforms):
            entry.update(Unit="sample-native", ID=f"sample-unit@{platform}", Platform=platform)
        return manifest.build(plan, factory.identity(), factory.classification())

    def test_all_twelve_are_distinct_deterministic_and_locally_resolvable(self):
        source = self.source()
        expected = expand(source)
        self.assertEqual(expected.payload, expand(source).payload)
        entries = expected.data()["plan"]["Selected"]
        self.assertEqual(len(entries), 12)
        self.assertEqual({entry["Venue"] for entry in entries}, set(FULL))
        rows = matrix.matrix(expected)["include"]
        resolved = [matrix.resolve_row(expected, row, expected.sha256) for row in rows]
        self.assertEqual(len({slot for items in resolved for slot, _ in items}), 12)
        for row in rows:
            wrong = dict(row, venue="wrong")
            with self.assertRaises(ValueError):
                matrix.resolve_row(expected, wrong, expected.sha256)

    def test_portable_linux_is_not_repeated_on_native_distros(self):
        data = self.source().data()
        portable = copy.deepcopy(data["plan"]["Selected"][0])
        portable.update(Unit="sample-portable", ID="sample-portable-unit@linux-debian")
        data["plan"]["Selected"].append(portable)
        expected = expand(manifest.build(data["plan"], data["identity"], data["classification"]))
        portable_work = [entry for entry in expected.data()["plan"]["Selected"]
                         if entry["Unit"] == "sample-portable"]
        self.assertEqual(len(portable_work), 1)
        self.assertEqual(portable_work[0]["Venue"], "linux")

    def test_missing_mobile_or_reexpanded_manifest_cannot_claim_full_venues(self):
        data = self.source().data()
        data["plan"]["Selected"] = data["plan"]["Selected"][:-1]
        with self.assertRaisesRegex(ValueError, "completeness"):
            expand(manifest.build(data["plan"], data["identity"], data["classification"]))
        with self.assertRaisesRegex(ValueError, "reuse"):
            expand(expand(self.source()))


if __name__ == "__main__":
    unittest.main()
