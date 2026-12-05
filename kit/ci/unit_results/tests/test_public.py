"""Public completion refuses missing/stale batches and never grants private admission."""

import copy
import unittest

from kit.ci.unit_results import matrix, public
from kit.ci.unit_results.tests.factory import manifest


class PublicCompletionTests(unittest.TestCase):
    def setUp(self):
        self.manifest = manifest(3)
        identity = self.manifest.data()["identity"]
        self.current = {key: identity[key] for key in public.FIELDS - {"manifest_sha256"}}
        self.current["manifest_sha256"] = self.manifest.sha256
        self.matrix = matrix.matrix(self.manifest)
        self.receipts = [dict(binding=self.current, row=row, outcome="success")
                         for row in self.matrix["include"]]
        self.needs = {"preflight": "success", "plan": "success", "shared": "success"}

    def test_complete_public_batches_are_only_a_necessary_condition(self):
        self.assertIsNone(public.verify(self.matrix, self.receipts, self.current, self.needs))

    def test_missing_duplicate_extra_skipped_cancelled_and_failed_refuse(self):
        for records in (self.receipts[:-1], self.receipts + self.receipts[:1],
                        [self.receipts[0]] * 3):
            with self.assertRaises(ValueError):
                public.verify(self.matrix, records, self.current, self.needs)
        for outcome in ("failure", "skipped", "cancelled", "", None):
            records = copy.deepcopy(self.receipts)
            records[0]["outcome"] = outcome
            with self.assertRaises(ValueError):
                public.verify(self.matrix, records, self.current, self.needs)

    def test_every_identity_field_and_actual_prerequisite_must_match(self):
        for key in self.current:
            records = copy.deepcopy(self.receipts)
            records[0]["binding"][key] = "stale" if key != "attempt" else 2
            with self.assertRaises(ValueError):
                public.verify(self.matrix, records, self.current, self.needs)
        for key in self.needs:
            with self.assertRaises(ValueError):
                public.verify(self.matrix, self.receipts, self.current,
                              dict(self.needs, **{key: "skipped"}))

    def test_private_fields_and_substituted_rows_refuse(self):
        for change in (dict(unit="private-fixture"), dict(platform="wrong"), dict(batch_size=2)):
            records = copy.deepcopy(self.receipts)
            records[0]["row"].update(change)
            with self.assertRaises(ValueError):
                public.verify(self.matrix, records, self.current, self.needs)


if __name__ == "__main__":
    unittest.main()
