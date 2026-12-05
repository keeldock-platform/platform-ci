"""Fresh canonical result reconciliation and adversarial completeness cases."""

import copy
import unittest

from kit.ci.unit_results.manifest import build
from kit.ci.unit_results.verify import verify
from factory import classification, identity, manifest, plan, results


class VerifyTests(unittest.TestCase):
    def test_work_binding_is_closed_and_run_selector_remains_unchanged(self):
        expected = manifest(2)
        records = results(expected)
        self.assertEqual(records[0]["identity"]["selector_sha256"], identity()["selector_sha256"])
        self.assertEqual(records[0]["identity"], records[1]["identity"])
        self.assertNotEqual(records[0]["work"]["slot"], records[1]["work"]["slot"])
        for binding in ({}, None, {"manifest_sha256": expected.sha256, "slot": "sample"},
                        dict(records[0]["work"], unit="private-name")):
            changed = copy.deepcopy(records)
            changed[0]["work"] = binding
            with self.subTest(binding=binding), self.assertRaises(ValueError):
                verify(expected, changed, identity(), expected.sha256)

    def test_changed_manifest_and_matching_results_cannot_replace_trusted_plan(self):
        expected = manifest()
        source = plan()
        source["Selected"][0]["Variant"] = "changed"
        changed = build(source, identity(), classification())
        with self.assertRaisesRegex(ValueError, "^unit-manifest-binding$"):
            verify(changed, results(changed), identity(), expected.sha256)
        for digest in (None, "", "f" * 64):
            with self.subTest(digest=digest), self.assertRaises(ValueError):
                verify(expected, results(expected), identity(), digest)

    def test_exact_results_pass_in_any_order(self):
        expected = manifest(3)
        verify(expected, list(reversed(results(expected))), identity(), expected.sha256)

    def test_missing_extra_duplicate_zero_and_stale_results_refuse(self):
        expected = manifest(2)
        records = results(expected)
        cases = [[], records[:1], records + records[:1], [records[0], records[0]],
                 results(manifest(3))[:2]]
        for records in cases:
            with self.subTest(count=len(records)), self.assertRaises(ValueError):
                verify(expected, records, identity(), expected.sha256)

    def test_every_identity_field_must_match_current_work(self):
        expected = manifest()
        for key in identity():
            records = results(expected)
            records[0]["identity"][key] = 2 if key == "attempt" else "stale"
            with self.subTest(key=key), self.assertRaises(ValueError):
                verify(expected, records, identity(), expected.sha256)

    def test_no_required_variant_or_shard_can_be_substituted(self):
        source = plan(4)
        for index, entry in enumerate(source["Selected"]):
            entry.update(ID="sample-unit@linux-debian", Unit="sample",
                         Variant=("light" if index < 2 else "dark"), Shard=f"{index % 2 + 1}/2")
        expected = build(source, identity(), classification())
        records = results(expected)
        verify(expected, records, identity(), expected.sha256)
        for index in range(4):
            changed = copy.deepcopy(records)
            changed[index] = copy.deepcopy(records[(index + 1) % 4])
            with self.subTest(index=index), self.assertRaises(ValueError):
                verify(expected, changed, identity(), expected.sha256)

    def test_failure_cancel_skip_unsupported_and_non_hosted_never_pass(self):
        mutations = {"state": ["failed", "cancelled", "skipped", "unknown", "superseded"],
                     "scope": ["local"], "ok": [False, 1], "exit_code": [1, 7, False],
                     "admission_eligible": [False, 1], "schema_version": [0, 2, True],
                     "error": [{"code": "check_failed"}], "local": [{}], "operation": [{}]}
        expected = manifest()
        for key, values in mutations.items():
            for value in values:
                records = results(expected)
                records[0][key] = value
                with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                    verify(expected, records, identity(), expected.sha256)
        for coverage in ({}, {"expected_platforms": [], "completed_platforms": []},
                         {"expected_platforms": ["ios-simulator"],
                          "completed_platforms": ["ios-simulator"]}):
            records = results(expected)
            records[0]["coverage"] = coverage
            with self.assertRaises(ValueError):
                verify(expected, records, identity(), expected.sha256)

    def test_skipped_missing_duplicate_and_failed_stage_evidence_refuses(self):
        expected = manifest()
        stages = results(expected)[0]["stages"]
        cases = [[], stages[:2], [stages[0]] * 3]
        for state in ("skipped", "failed", "cancelled", "blocked", "unknown", "running"):
            changed = copy.deepcopy(stages)
            for stage in changed:
                stage["state"] = state
            cases.append(changed)
        for value in cases:
            records = results(expected)
            records[0]["stages"] = value
            with self.subTest(stages=value), self.assertRaises(ValueError):
                verify(expected, records, identity(), expected.sha256)

    def test_stage_platform_failure_and_chronology_refuse(self):
        mutations = {"platform": "web-linux", "failure_class": "product", "slot": "unit-name",
                     "started_at": "yesterday", "completed_at": "2026-12-03T00:00:00Z"}
        expected = manifest()
        for key, value in mutations.items():
            records = results(expected)
            records[0]["stages"][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                verify(expected, records, identity(), expected.sha256)

    def test_valid_timestamps_pass_and_reversed_or_non_rfc3339_times_refuse(self):
        expected = manifest()
        records = results(expected)
        for stage in records[0]["stages"]:
            stage.update(started_at="2026-12-03T00:00:00Z", completed_at="2026-12-03T00:00:01Z")
        verify(expected, records, identity(), expected.sha256)
        for timestamp in ("2026-12-02T00:00:00Z", "2026-12-03T00:00Z",
                          "2026-12-03 00:00:01Z", "2026-12-03T00:00:01"):
            changed = copy.deepcopy(records)
            changed[0]["stages"][0]["completed_at"] = timestamp
            with self.subTest(timestamp=timestamp), self.assertRaises(ValueError):
                verify(expected, changed, identity(), expected.sha256)

    def test_malformed_bounded_mutation_corpus_fails_with_source_free_errors(self):
        expected = manifest()
        for value in (None, True, 1, "PRIVATE_CANARY", [], {}):
            for key in results(expected)[0]:
                records = results(expected)
                if value == records[0][key] or key == "cli_version" and type(value) is str:
                    continue
                records[0][key] = value
                with self.subTest(key=key, value=value), \
                        self.assertRaisesRegex(ValueError, "^unit-"):
                    verify(expected, records, identity(), expected.sha256)


if __name__ == "__main__":
    unittest.main()
