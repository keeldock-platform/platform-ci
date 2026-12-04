"""bootstrap.prepare, protect_capture and SourceLease.acquire agree on the capture path."""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from kit.ci.unit_route import bootstrap
from kit.ci.unit_route.tests import lease_stubs

GIT = ("git", "-c", "commit.gpgsign=false", "-c", "user.name=fixture",
       "-c", "user.email=fixture@example.invalid")


def stub(path, text):
    path.write_text(text.format(python=sys.executable))
    path.chmod(0o700)


@unittest.skipIf(os.name == "nt", "stand-in executables are POSIX scripts")
class LeaseTests(unittest.TestCase):
    def setUp(self):
        previous = os.umask(0o077)  # the route entry's own umask
        self.addCleanup(os.umask, previous)
        self.base = Path(tempfile.mkdtemp(prefix="lease-")).resolve()
        self.addCleanup(shutil.rmtree, self.base)
        self.source = self.base / "source"
        self.source.mkdir()
        subprocess.run([*GIT, "init", "--quiet"], cwd=self.source, check=True)
        (self.source / "file.txt").write_text("fixture\n")
        subprocess.run([*GIT, "add", "file.txt"], cwd=self.source, check=True)
        subprocess.run([*GIT, "commit", "--quiet", "-m", "fixture"], cwd=self.source, check=True)
        self.sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.source, check=True,
                                  capture_output=True, text=True).stdout.strip()
        self.control = self.base / "control-stub"
        self.acquirer = self.base / "acquire-stub"
        stub(self.control, lease_stubs.CONTROL)
        stub(self.acquirer, lease_stubs.ACQUISITION)

    def run_offline(self, original):
        def run(capture, argv, cwd, *args, **options):
            if argv[0] == "git" and argv[1] == "rev-parse" and Path(cwd).name == "public-kit":
                return (bootstrap.KIT_SHA + "\n").encode()
            if argv[:2] == ["git", "checkout"]:
                (Path(cwd) / "cmd").mkdir()  # the pinned kit's command directory
            if argv[0] in ("git", "go") and argv[1] != "build":
                return b""
            if argv[:2] == ["go", "build"]:
                target = argv[argv.index("-o") + 1]
                shutil.copyfile(self.control if argv[-1].endswith("unit-control")
                                else self.acquirer, target)
                os.chmod(target, 0o700)
                return b""
            return original(capture, argv, cwd, *args, **options)
        return run

    def test_private_capture_still_receives_the_acquisition_sink(self):
        state = self.base / "state"
        state.mkdir(mode=0o700)
        capture = bootstrap.owner.Capture(state / "capture")
        original = bootstrap.owner.Capture.run
        environment = dict(SOURCE_SHA=self.sha)
        with patch.object(bootstrap.owner.Capture, "run", self.run_offline(original)), \
                patch.dict(os.environ, environment):
            bootstrap.prepare(capture, state)
            self.assertFalse((state / "capture-bootstrap").exists())
            self.assertEqual(oct(capture.directory.stat().st_mode & 0o777), "0o700")
            authority = dict(SOURCE_SHA=self.sha, FIXTURE_SOURCE=str(self.source))
            lease = bootstrap.owner.SourceLease(capture, state, authority)
            root = lease.acquire()
            self.assertEqual(root.read_text() if root.is_file() else
                             (root / "file.txt").read_text(), "fixture\n")
            lease.close()
        self.assertEqual(capture.directory, state / "capture")
        self.assertTrue((capture.directory / "trusted-acquisition").is_dir())
        self.assertTrue((capture.directory / "lease.stderr").is_file())
        self.assertEqual(capture.test_root, state / "private/test-root")
        self.assertTrue(lease.record["release_complete"])

    def test_every_private_directory_is_made_by_the_owner(self):
        """Windows private-tree refuses Python-made 0o700 directories (extra ACEs)."""
        state = self.base / "state"
        state.mkdir(mode=0o700)
        capture = bootstrap.owner.Capture(state / "capture")
        original = bootstrap.owner.Capture.run
        with patch.object(bootstrap.owner.Capture, "run", self.run_offline(original)), \
                patch.dict(os.environ, dict(SOURCE_SHA=self.sha)):
            bootstrap.prepare(capture, state)
        made = set((state / "owner-made.log").read_text().split())
        found = {str(path) for root in (state / "private", state / "capture")
                 for path in [root, *root.rglob("*")] if path.is_dir()}
        self.assertTrue(found)
        self.assertLessEqual(found, made)


if __name__ == "__main__":
    unittest.main()
