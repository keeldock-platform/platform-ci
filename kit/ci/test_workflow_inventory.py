"""Every workflow has an explicit split decision; deferred default bytes cannot drift."""

import hashlib
import json
import re
from pathlib import Path
import unittest

from diagnostic import selection
import three_platform

ROOT = three_platform.ROOT
INVENTORY = ROOT / "kit/ci/machines/workflows.json"


def validate(rows, contents):
    names = [row["workflow"] for row in rows]
    if len(names) != len(set(names)) or set(names) != set(contents):
        raise ValueError("workflow-inventory-coverage")
    for row in rows:
        if row["status"] not in ("supported", "blocked", "not-applicable"):
            raise ValueError("workflow-inventory-decision")
        if not all(row[field] for field in ("implementation", "identity", "needs", "risk")):
            raise ValueError("workflow-inventory-review-required")
        if row["status"] != "supported":
            if hashlib.sha256(contents[row["workflow"]]).hexdigest() != row["default_sha256"]:
                raise ValueError("workflow-default-bytes-changed")


class WorkflowInventoryTests(unittest.TestCase):
    def setUp(self):
        self.rows = json.loads(INVENTORY.read_text())
        self.contents = {path.name: path.read_bytes()
                         for path in (ROOT / ".github/workflows").glob("*.yml")}

    def test_every_workflow_defaults_and_split_decision(self):
        validate(self.rows, self.contents)
        supported = [row["workflow"] for row in self.rows if row["status"] == "supported"]
        self.assertEqual(supported, ["core-build-diagnostic-return.yml",
                                     "core-linux-quick-return.yml", "core-three-platform.yml",
                                     "linux-source-admission.yml", "macos-core-contract.yml"])
        text = self.contents["core-three-platform.yml"].decode()
        self.assertIn("default: all", text)
        self.assertIn("default: ''", text)
        self.assertIn("kit/ci/diagnostic/selection.py", text)
        self.assertEqual(selection.parse()["scope"], "full")
        self.assertEqual(selection.parse("ios", "t01")["scope"], "diagnostic")

    def test_linux_migrations_keep_mandatory_policy_checks_and_report_unqualified(self):
        for name in ("linux-source-admission.yml", "core-linux-quick-return.yml"):
            row = next(row for row in self.rows if row["workflow"] == name)
            self.assertTrue(row["qualification"].startswith("unqualified:"))
            text = self.contents[name].decode()
            self.assertIn("python3 -B kit/bootstrap/test_policy_linux.py", text)
            self.assertIn('kit/bootstrap/check_candidate.py --root "$CI_WORKSPACE"', text)
            unit = re.search(r"^  [a-z-]+-unit:\n(.*?)(?=^  [a-z-]+:)", text,
                             re.MULTILINE | re.DOTALL).group(1)
            self.assertNotIn("continue-on-error: true", unit)

    def test_missing_duplicate_unknown_and_changed_workflows_refuse(self):
        for rows, contents in ((self.rows[:-1], self.contents),
                               (self.rows + [self.rows[0]], self.contents),
                               (self.rows, dict(self.contents, surprise=b""))):
            with self.assertRaises(ValueError):
                validate(rows, contents)
        for row in self.rows:
            if row["status"] == "supported":
                continue
            with self.subTest(workflow=row["workflow"]), self.assertRaisesRegex(
                    ValueError, "workflow-default-bytes-changed"):
                validate(self.rows, dict(self.contents, **{row["workflow"]: b"changed"}))

    def test_every_blocked_split_names_the_required_security_contract(self):
        for row in self.rows:
            if row["status"] != "blocked":
                continue
            with self.subTest(workflow=row["workflow"]):
                self.assertNotIn("tests:\n", self.contents[row["workflow"]].decode())
                self.assertGreater(len(row["needs"]), 40)
                self.assertGreater(len(row["risk"]), 40)


if __name__ == "__main__":
    unittest.main()
