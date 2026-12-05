"""Source-free disabled dispatch and separate nightly/release policy contracts."""

from datetime import datetime, timedelta
import json
from pathlib import Path
import unittest

from kit.ci.nightly import policy

from kit.ci.nightly.tests.factory import full, hour


class PolicyTests(unittest.TestCase):
    def test_every_utc_day_has_a_bounded_obligation(self):
        first = policy.window(hour(3))
        second = policy.window(hour(3) + timedelta(days=1))
        self.assertEqual(first.due, hour(0))
        self.assertEqual(first.deadline, hour(8))
        self.assertEqual(second.due - first.due, timedelta(days=1))
        for allowance in (timedelta(0), timedelta(days=2)):
            with self.assertRaises(ValueError):
                policy.window(hour(3), allowance)
        with self.assertRaises(ValueError):
            policy.window(datetime(2026, 1, 2))

    def test_full_reasons_and_concurrency_are_separate(self):
        identity = full()[1].identity
        self.assertEqual(policy.scope("ordinary"), "affected")
        groups = set()
        for reason in ("ordinary", "nightly", "release"):
            groups.add(policy.concurrency(identity, reason))
        self.assertEqual(len(groups), 3)
        for reason in ("nightly", "release", "global", "unknown"):
            self.assertEqual(policy.scope(reason), "full")
        with self.assertRaises(ValueError):
            policy.scope("diagnostic")

    def test_template_cannot_enable_or_dispatch_a_workflow(self):
        path = Path(__file__).resolve().parents[1] / "dispatch-contract.json"
        contract = json.loads(path.read_text())
        self.assertIs(contract["enabled"], False)
        self.assertIs(contract["schedule"]["trigger_enabled"], True)
        self.assertEqual(contract["schedule"]["workflow"], ".github/workflows/source-ci.yml")
        self.assertEqual(contract["schedule"]["branch"], "refs/heads/main")
        self.assertEqual(contract["schedule"]["cron"], "17 2 * * *")
        self.assertEqual(contract["schedule"]["kill_switch_var"], "UNIT_NIGHTLY_ENABLED")
        self.assertEqual(contract["release_freeze"]["switch_var"], "UNIT_RELEASE_FREEZE")
        self.assertEqual(contract["release_freeze"]["release_sha_var"], "UNIT_RELEASE_SHA")
        self.assertEqual(contract["release_freeze"]["non_release_outcome"], "fail-closed")
        self.assertEqual(contract["dispatch_template"]["scope"], "full")
        self.assertEqual(contract["authority_owner"], "existing-coordinator")
        self.assertNotIn("run", contract["dispatch_template"])
