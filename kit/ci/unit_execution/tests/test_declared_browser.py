"""Selected reports reuse the existing owner while legacy all-engine parsing stays strict."""

import copy
import json
from pathlib import Path
import sys
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from test_production_profile import browser_report
import production_profile


class DeclaredBrowserTests(unittest.TestCase):
    def validate(self, report, selected="chromium"):
        now = time.time()
        return production_profile.browser_results(json.dumps(report).encode(), now - 1, now + 1,
                                                  selected_project=selected)

    def test_exact_single_project_nonzero_report_is_accepted(self):
        report = browser_report({"chromium": "passed"})
        self.assertEqual(self.validate(report), {"chromium": 1})
        with self.assertRaises(AssertionError):
            self.validate(report, None)

        # Real Playwright --project=chromium keeps all config projects but runs only chromium tests.
        multi_cfg = copy.deepcopy(report)
        multi_cfg["config"]["projects"] = [{"id": name, "name": name}
                                           for name in ("firefox", "chromium", "webkit")]
        self.assertEqual(self.validate(multi_cfg), {"chromium": 1})
        with self.assertRaises(AssertionError):
            self.validate(multi_cfg, None)

    def test_wrong_extra_stale_skipped_failed_and_retried_reports_refuse(self):
        original = browser_report({"chromium": "passed"})
        for report in (browser_report({"firefox": "passed"}), browser_report(),
                       browser_report({"chromium": "skipped"}),
                       browser_report({"chromium": "passed"}, time.time() - 3600)):
            with self.assertRaises(AssertionError):
                self.validate(report)
        for mutation in (dict(status="failed"), dict(retry=1), dict(retry=True)):
            report = copy.deepcopy(original)
            report["suites"][0]["specs"][0]["tests"][0]["results"][0].update(mutation)
            with self.assertRaises(AssertionError):
                self.validate(report)
        report = copy.deepcopy(original)
        results = report["suites"][0]["specs"][0]["tests"][0]["results"]
        results.append(copy.deepcopy(results[0]))
        with self.assertRaises(AssertionError):
            self.validate(report)


if __name__ == "__main__":
    unittest.main()
