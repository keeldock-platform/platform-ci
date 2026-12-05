"""Environment/venue readbacks refuse absent authority; no local result claims a hosted VM."""

import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from kit.ci.unit_execution.context import JobFence, credentials, venue_current
from kit.ci.unit_results.tests import factory


class ContextTests(unittest.TestCase):
    def test_local_or_self_hosted_process_cannot_claim_the_hosted_vm_fence(self):
        expected = factory.manifest()
        request = SimpleNamespace(manifest=expected, identity=factory.identity(),
                                  digest=expected.sha256)
        fence = JobFence(None, None, Path("/unavailable"), request, None)
        for environment in ({}, {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "self-hosted"}):
            with patch.dict("os.environ", environment, clear=True), self.assertRaises(ValueError):
                fence()

    def test_read_credentials_are_absent_in_parent_and_all_children(self):
        credentials({"PATH": "synthetic"}, {"PATH": "synthetic", "CARGO_HOME": "synthetic"})
        for name in ("SOURCE_READ_01", "SOURCE_READ_32", "SOURCE_MAP", "SOURCE_READER_TOKEN",
                     "SYNTHETIC_SOURCE_TOKEN", "source_read_02"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                credentials({name: ""}, {})
        for name in ("GITHUB_TOKEN", "ACTIONS_RUNTIME_TOKEN", "ACTIONS_CACHE_URL",
                     "ACTIONS_ID_TOKEN_REQUEST_URL", "SOURCE_MAP_SECRET"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                credentials({}, {name: ""})

    def test_native_architecture_and_mobile_host_mismatch_refuse(self):
        with patch("platform.system", return_value="Darwin"), \
                patch("platform.machine", return_value="arm64"):
            venue_current("macos")
            venue_current("ios")
            for venue in ("macos-intel", "windows", "windows-arm", "linux-arm", None):
                with self.subTest(venue=venue), self.assertRaises(ValueError):
                    venue_current(venue)
        with patch("platform.system", return_value="Windows"), \
                patch("platform.machine", return_value="ARM64"):
            venue_current("windows-arm")
            with self.assertRaises(ValueError):
                venue_current("windows")


if __name__ == "__main__":
    unittest.main()
