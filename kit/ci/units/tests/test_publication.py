"""Synthetic confidentiality regressions through the existing publication owners."""

import base64
import copy
import json
from pathlib import Path
import secrets
import sys
import unittest

REPO = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(REPO / "kit/confinement"))
sys.path.insert(0, str(REPO / "kit/ci/units"))
import log_canary

FIXTURES = Path(__file__).parent / "fixtures"


class PublicationTests(unittest.TestCase):
    def setUp(self):
        self.canary = secrets.token_hex(32)
        self.config = log_canary.compute_config(self.canary)

    def test_canary_present_privately_and_absent_from_public_envelope(self):
        descriptor = json.loads((FIXTURES / "descriptor.json").read_text())
        private = copy.deepcopy(descriptor)
        private["owner"] = self.canary
        self.assertEqual(log_canary.scan_bytes(json.dumps(private).encode(), self.config),
                         log_canary.PRESENT)
        public = (FIXTURES / "result.json").read_bytes()
        self.assertEqual(log_canary.scan_bytes(public, self.config), log_canary.ABSENT)
        value = json.loads(public)
        self.assertIsNone(value["local"])
        self.assertFalse(value["admission_eligible"])
        self.assertEqual(value["stages"], [])

    def test_leak_scanner_refuses_raw_and_encoded_private_content(self):
        raw = self.canary.encode()
        payloads = [raw, base64.b64encode(raw), raw.hex().encode(),
                    self.canary.encode("utf-16le")]
        for payload in payloads:
            with self.subTest(encoding=len(payload)):
                self.assertEqual(log_canary.scan_bytes(payload, self.config),
                                 log_canary.PRESENT)

    def test_no_local_schema_or_graph_engine(self):
        root = REPO / "kit/ci/units"
        self.assertFalse((root / "schema.json").exists())
        contract = json.loads((root / "owners.json").read_text())
        self.assertEqual(contract["descriptor_schema"], "schemas/unit-v1.json")
        self.assertEqual(contract["graph_projection"], "internal/planner/nx.go")
        self.assertEqual(contract["result_protocol"], "internal/protocol/result.go")
        self.assertEqual(contract["descriptor_versions"], [1])
        self.assertEqual(contract["result_versions"], [1])


if __name__ == "__main__":
    unittest.main()
