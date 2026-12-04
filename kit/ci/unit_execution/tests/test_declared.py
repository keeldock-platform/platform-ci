"""Declared commands retain original exits; no UI proof callback participates in production."""

from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from kit.ci.unit_execution import declared
from kit.ci.unit_execution.tests.factory import setup


class ReportControl:
    def __init__(self):
        self.calls = []
        self.count = 1

    def call(self, operation, request):
        self.calls.append((operation, request))
        return dict(tests=self.count)


class DeclaredTests(unittest.TestCase):
    def setUp(self):
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.request, self.gate, self.runtime = setup(self.directory.name, 1)
        self.entry = self.request.manifest.data()["plan"]["Selected"][0]
        self.control = ReportControl()
        project = self.runtime.project
        self.report = project / "sample/result.xml"
        sources = {"sample": dict(Root=str(project))}
        self.owner = declared.Reports(self.control, dict(sources=sources),
            dict(catalogue=[dict(id=self.entry["Unit"], checks={self.entry["Check"]:
                dict(reports=["sample/result.xml"], variants=[])})],
                 origins={self.entry["Unit"]: str(project)}), None)
        original = self.runtime.capture.run
        def capture(argv, cwd, timeout):
            original(argv, cwd, timeout)
            self.report.write_bytes(b"<testsuite><testcase name='actual'/></testsuite>")
            return b"captured output is private"
        self.runtime.capture.run = capture

    def test_commands_are_unchanged_and_canonical_report_owner_is_called(self):
        self.assertTrue(declared.run(self.request, self.gate, self.runtime, self.owner)["passed"])
        self.assertEqual(self.runtime.capture.records[0]["argv"], self.entry["Commands"][0]["argv"])
        operation, request = self.control.calls[0]
        self.assertEqual(operation, "reports")
        self.assertEqual(request["entry"], self.entry)
        self.assertIn("started_at", request)

    def test_nonzero_exit_is_retained_and_never_replaced_by_a_report_pass(self):
        self.runtime.capture.fail = True
        result = declared.run(self.request, self.gate, self.runtime, self.owner)
        self.assertFalse(result["passed"])
        self.assertEqual(result["outcomes"][0]["records"][0]["exit"], 7)
        self.assertEqual(self.control.calls, [])

    def test_zero_unit_count_and_missing_or_stale_reports_fail(self):
        self.control.count = 0
        self.assertFalse(declared.run(self.request, self.gate, self.runtime, self.owner)["passed"])
        verify = self.owner.verifier(self.entry)
        self.report.unlink()
        with self.assertRaises(ValueError):
            verify([], (0, 1))

    def test_prerequisite_mismatch_releases_no_command(self):
        outcomes = dict(preflight="success", plan="success", shared="failure")
        gate = replace(self.gate, outcomes=outcomes)
        self.assertFalse(declared.run(self.request, gate, self.runtime, self.owner)["passed"])
        self.assertEqual(self.runtime.capture.records, [])


if __name__ == "__main__":
    unittest.main()
