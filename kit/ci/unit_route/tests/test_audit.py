"""The actual public rollup fails on failed prerequisites and incomplete current receipts."""

import copy
import json
from pathlib import Path
import tempfile
import unittest

from kit.ci.unit_execution import full
from kit.ci.unit_execution.tests.test_full import snapshot
from kit.ci.unit_results.tests import factory
from kit.ci.unit_route import audit, planning


class AuditTests(unittest.TestCase):
    def test_complete_success_and_missing_duplicate_stale_skipped_refusals(self):
        expected = full.compile(snapshot(), factory.identity(), factory.classification())
        routing = planning.routing(expected)
        binding = planning.public_binding(expected)
        outputs = {key: json.dumps(value) for key, value in routing.items()}
        outputs["manifest_sha256"] = expected.sha256
        needs = {key: dict(result="success") for key in ("preflight", "plan", "shared", "execute")}
        needs["plan"]["outputs"] = outputs
        rows = [entry["work"] for group in routing.values() for entry in group["include"]]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            files = []
            for index, row in enumerate(rows):
                directory = root / f"receipt-{index}"
                directory.mkdir()
                path = directory / "receipt.json"
                path.write_text(json.dumps(dict(binding=binding, row=row, outcome="success")))
                files.append(path)
            current = {key: value for key, value in binding.items() if key != "manifest_sha256"}
            audit.verify(needs, current, root)
            original = files[0].read_text()
            stale = dict(binding=dict(binding, attempt=9), row=rows[0], outcome="success")
            for bad in (None, files[1].read_text(), json.dumps(stale)):
                if bad is None:
                    files[0].unlink()
                else:
                    files[0].write_text(bad)
                with self.assertRaises(ValueError):
                    audit.verify(needs, current, root)
                files[0].write_text(original)
            for state in ("skipped", "cancelled", "failure"):
                bad = copy.deepcopy(needs)
                bad["execute"]["result"] = state
                with self.assertRaises(ValueError):
                    audit.verify(bad, current, root)


if __name__ == "__main__":
    unittest.main()
