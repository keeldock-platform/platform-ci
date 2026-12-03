"""Private manifest identity, completeness and classification refusal cases."""

import copy
import unittest

from kit.ci.unit_results import manifest as owner
from factory import classification, identity, manifest, plan


class ManifestTests(unittest.TestCase):
    def test_snapshot_is_immutable_and_every_private_plan_field_is_bound(self):
        source, bound = plan(), identity()
        expected = owner.build(source, bound, classification())
        original = expected.sha256
        source["Selected"][0]["Commands"][0]["argv"].append("changed")
        bound["attempt"] = 2
        self.assertEqual(expected.sha256, original)
        self.assertNotEqual(owner.build(source, bound, classification()).sha256, original)
        detached = expected.data()
        detached["plan"]["Selected"].clear()
        self.assertEqual(len(expected.data()["plan"]["Selected"]), 1)
        self.assertNotIn("sample", repr(expected))

    def test_current_identity_drift_fails_for_every_field(self):
        expected = manifest()
        for key in identity():
            changed = identity()
            changed[key] = 2 if key == "attempt" else "stale"
            with self.subTest(key=key), self.assertRaises(ValueError):
                owner.validate(expected, changed)

    def test_incomplete_or_unknown_history_never_becomes_empty_green(self):
        for key in ("history_complete", "paths_verified"):
            proof = classification("docs-only")
            proof[key] = False
            with self.subTest(key=key), self.assertRaises(ValueError):
                owner.build(plan(), identity(), proof)
        for count in (0, owner.MAX_WORK + 1):
            with self.subTest(count=count), self.assertRaises(ValueError):
                owner.build(plan(count), identity(), classification())

    def test_duplicate_or_unsupported_plan_work_fails(self):
        source = plan()
        source["Selected"].append(copy.deepcopy(source["Selected"][0]))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            owner.build(source, identity(), classification())
        for platform in ("unknown", "unsupported-mobile"):
            with self.subTest(platform=platform), self.assertRaises(ValueError):
                owner.build(plan(platform=platform), identity(), classification())

    def test_canonical_mobile_platforms_have_explicit_work_and_no_implicit_qualification(self):
        for platform in ("ios-simulator", "android-emulator"):
            expected = owner.build(plan(platform=platform), identity(), classification())
            self.assertEqual(expected.data()["plan"]["Selected"][0]["Platform"], platform)

    def test_variant_shard_and_private_command_change_work_binding(self):
        base = manifest()
        selectors = {owner.work_binding(base, "s00000")["manifest_sha256"]}
        for key in ("Variant", "Shard", "Commands", "Tests"):
            source = plan()
            source["Selected"][0][key] = ["changed"] if key in ("Commands", "Tests") else "changed"
            changed = owner.build(source, identity(), classification())
            selectors.add(owner.work_binding(changed, "s00000")["manifest_sha256"])
        self.assertEqual(len(selectors), 5)

    def test_docs_only_requires_policy_work_and_no_native_requires_browser(self):
        source = plan()
        with self.assertRaises(ValueError):
            owner.build(source, identity(), classification("docs-only"))
        source["Selected"][0]["Check"] = "lint"
        owner.build(source, identity(), classification("docs-only"))
        with self.assertRaises(ValueError):
            owner.build(source, identity(), classification("no-native-work"))
        owner.build(plan(platform="web-linux"), identity(), classification("no-native-work"))

    def test_recovered_manifest_must_be_canonical_bounded_and_current(self):
        for payload in (b"null", b"{}", b"[", b"\xff", b" " * (owner.MAX_BYTES + 1)):
            with self.subTest(length=len(payload)), self.assertRaises(ValueError):
                owner.validate(owner.Manifest(payload), identity())
        expected = manifest()
        with self.assertRaises(ValueError):
            owner.validate(owner.Manifest(expected.payload + b" "), identity())

    def test_unsafe_opaque_work_slots_fail(self):
        for slot in ("sample-unit", "s0", "s00001", "s-0001", "s00000\n", None):
            with self.subTest(slot=slot), self.assertRaises(ValueError):
                owner.work_binding(manifest(), slot)


if __name__ == "__main__":
    unittest.main()
