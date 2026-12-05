"""Lifecycle owner delegation and dispatch supersession, with no hosted-proof claims."""

from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

from kit.ci.unit_execution.native import run
from kit.ci.unit_execution.session import Fence, Session
from kit.ci.unit_execution.tests.factory import setup


class SessionTests(unittest.TestCase):
    def setUp(self):
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.request, self.gate, self.runtime = setup(self.directory.name, batch_size=2)
        self.events = []
        self.snapshot = Fence(self.request.identity, self.request.digest, "linux-debian",
                              "hosted-ephemeral-vm", True)
        self.owner = SimpleNamespace(
            RECIPIENT="synthetic-recipient",
            write=lambda *args: self.events.append("write"),
            seal=lambda *args: self.events.append("seal"),
            cleanup_run=lambda *args: self.events.append("cleanup"))
        self.runtime.capture.directory = Path(self.directory.name)
        self.session = Session(self.owner, self.runtime.capture, Path(self.directory.name),
                               self.runtime.project, SimpleNamespace(close=self.close),
                               lambda: self.snapshot, self.provision)
        self.runtime.hooks = self.session

    def close(self):
        self.events.append("close")

    def provision(self, profiles):
        self.events.append("prepare")

    def test_owner_closes_seals_then_cleans_without_copying_protocol(self):
        self.assertTrue(run(self.request, self.gate, self.runtime)["passed"])
        self.assertEqual(self.events, ["prepare", "close", "write", "seal", "cleanup"])
        self.assertTrue(self.session.sealed)

    def test_superseded_dispatch_or_first_failure_snapshot_releases_no_work(self):
        self.snapshot = replace(self.snapshot, active=False)
        self.assertFalse(run(self.request, self.gate, self.runtime)["passed"])
        self.assertEqual(self.runtime.capture.records, [])
        self.assertEqual(self.events, ["close", "cleanup"])

    def test_expired_or_unqualified_boundary_cannot_authorize(self):
        baseline = self.snapshot
        for field, value in (("credentials_disposed", False), ("cache_mode", "restore"),
                             ("boundary", "observed"), ("boundary", "accepted"),
                             ("boundary", "hardened-reviewed-build"), ("platform", "windows-x64")):
            with self.subTest(field=field):
                self.snapshot = replace(baseline, **{field: value})
                self.session.request = None
                self.assertFalse(run(self.request, self.gate, self.runtime)["passed"])
        self.assertEqual(self.runtime.capture.records, [])

    def test_freshness_rechecked_after_provision_before_any_command(self):
        def supersede(profiles):
            self.snapshot = replace(self.snapshot, active=False)
        self.session.provision = supersede
        self.assertFalse(run(self.request, self.gate, self.runtime)["passed"])
        self.assertEqual(self.runtime.capture.records, [])

    def test_freshness_rechecked_between_commands(self):
        original = self.runtime.capture.run
        def supersede(argv, cwd, timeout):
            original(argv, cwd, timeout)
            self.snapshot = replace(self.snapshot, active=False)
        self.runtime.capture.run = supersede
        result = run(self.request, self.gate, self.runtime)
        self.assertFalse(result["passed"])
        self.assertEqual(len(self.runtime.capture.records), 1)
        self.assertEqual(result["outcomes"][1]["state"], "failed")

    def test_missing_source_lease_cannot_seal(self):
        self.session.lease = None
        self.assertFalse(run(self.request, self.gate, self.runtime)["passed"])
        self.assertEqual(self.runtime.capture.records, [])
        self.assertNotIn("seal", self.events)
        self.assertEqual(self.events[-1], "cleanup")


if __name__ == "__main__":
    unittest.main()
