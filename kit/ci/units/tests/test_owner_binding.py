"""Check refusal of a substituted or modified compatibility owner."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import check_owners


class OwnerBindingTests(unittest.TestCase):
    def test_real_git_refuses_untracked_and_ignored_owner_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            root, contract_root = self.create_git_owner(Path(directory))
            with patch.object(check_owners, "ROOT", contract_root):
                check_owners.verify_checkout(root)
                for relative in ["internal/catalog/unreviewed_test.go", "schemas/extra.json",
                                 "ignored/extra.go", "ignored/extra.json", "notes.txt"]:
                    self.assert_extra_file_refused(root, relative)

    def create_git_owner(self, directory):
        root = directory / "owner"
        root.mkdir()
        subprocess.run(["git", "init", "--quiet", str(root)], check=True)
        (root / "README.md").write_text("Synthetic owner fixture.\n")
        (root / ".gitignore").write_text("ignored/\n")
        subprocess.run(["git", "-C", str(root), "add", "README.md", ".gitignore"],
                       check=True)
        subprocess.run(["git", "-C", str(root), "-c", "user.name=Synthetic Fixture",
                        "-c", "user.email=fixture@example.invalid", "commit", "--quiet",
                        "-m", "Add synthetic owner fixture"], check=True)
        sha = subprocess.check_output(["git", "-C", str(root), "rev-parse", "HEAD"],
                                      text=True).strip()
        contract_root = directory / "contract"
        contract_root.mkdir()
        contract = {"kit_sha": sha, "files": {
            "README.md": hashlib.sha256((root / "README.md").read_bytes()).hexdigest(),
        }}
        (contract_root / "owners.json").write_text(json.dumps(contract))
        return root, contract_root

    def assert_extra_file_refused(self, root, relative):
        extra = root / relative
        extra.parent.mkdir(parents=True, exist_ok=True)
        extra.write_text("// Synthetic inert fixture\n" if extra.suffix == ".go" else "{}\n")
        try:
            with self.assertRaisesRegex(ValueError, "owner-dirty"):
                check_owners.verify_checkout(root)
            with patch.object(check_owners, "run_check") as execute:
                with self.assertRaisesRegex(ValueError, "owner-dirty"):
                    check_owners.run(root, root.parent / "output")
                execute.assert_not_called()
        finally:
            extra.unlink()
        check_owners.verify_checkout(root)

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
