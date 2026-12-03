"""Check refusal of a substituted or modified compatibility owner."""

import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import check_owners


class OwnerBindingTests(unittest.TestCase):
    def test_pinned_owner_and_clean_content(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "owner").write_bytes(b"synthetic owner\n")
            contract = {"kit_sha": "a" * 40, "files": {
                "owner": hashlib.sha256(b"synthetic owner\n").hexdigest(),
            }}
            (root / "owners.json").write_text(json.dumps(contract))
            with patch.object(check_owners, "ROOT", root):
                self.assert_binding(root, contract)

    def assert_binding(self, root, contract):
        with patch.object(check_owners.subprocess, "check_output",
                          side_effect=["a" * 40, ""]):
            self.assertEqual(check_owners.verify_checkout(root), contract)
        with patch.object(check_owners.subprocess, "check_output", return_value="b" * 40):
            with self.assertRaisesRegex(ValueError, "owner-revision"):
                check_owners.verify_checkout(root)
        with patch.object(check_owners.subprocess, "check_output",
                          side_effect=["a" * 40, " M owner"]):
            with self.assertRaisesRegex(ValueError, "owner-dirty"):
                check_owners.verify_checkout(root)
        (root / "owner").write_bytes(b"modified owner\n")
        with patch.object(check_owners.subprocess, "check_output",
                          side_effect=["a" * 40, ""]):
            with self.assertRaisesRegex(ValueError, "owner-content"):
                check_owners.verify_checkout(root)


if __name__ == "__main__":
    unittest.main()
