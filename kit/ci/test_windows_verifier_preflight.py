from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import windows_verifier_preflight as subject


PIN = "a" * 40


class PublicStatusesTests(unittest.TestCase):
    def test_only_fixed_names_and_boolean_outcomes_leave_details(self):
        details = {"kit_sha": PIN, "steps": {
            name: {"pass": True, "details": {"private-fixture": "do-not-publish"}} for name in subject.STEPS}}
        statuses = subject.public_statuses(details, PIN)
        self.assertEqual(statuses, [(name, True) for name in subject.STEPS])
        self.assertNotIn("do-not-publish", repr(statuses))
        details["steps"][subject.STEPS[0]]["pass"] = 1
        self.assertFalse(subject.public_statuses(details, PIN)[0][1])

    def test_missing_steps_cannot_pass(self):
        self.assertTrue(all(not passed for name, passed in subject.public_statuses({"kit_sha": PIN, "steps": {}}, PIN)))

    def test_unknown_step_or_wrong_pin_refuses(self):
        for data in ({"kit_sha": "wrong", "steps": {}}, {"kit_sha": PIN, "steps": {"untrusted-label": {}}}):
            with self.assertRaises(AssertionError):
                subject.public_statuses(data, PIN)


if __name__ == "__main__":
    unittest.main()
