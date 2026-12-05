"""Hosted-only maintained Dinghy installation and captured target-runner invocation."""

import json
import os
from pathlib import Path
import sys

VERSION = "0.8.6"
TARGETS = {
    "ios": frozenset(("aarch64-apple-ios-sim",)),
    "android": frozenset(("x86_64-linux-android", "aarch64-linux-android")),
}


def install(capture, state, venue):
    if venue not in TARGETS:
        return
    if (os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"):
        raise ValueError("unit-mobile-hosted-only")
    root = state / "dinghy"
    capture.run(["cargo", "+1.99.1", "install", "cargo-dinghy", "--locked", "--version",
                 VERSION, "--root", str(root), "--jobs", "2"], state, timeout=1200)
    executable = root / "bin/cargo-dinghy"
    if not executable.is_file() or executable.is_symlink():
        raise ValueError("unit-mobile-tool")


def device(environment, venue):
    """The job's already booted device, so a Dinghy command never boots a second one."""
    name = "KD_CI_SIMULATOR_UDID" if venue == "ios" else "ANDROID_SERIAL"
    return environment.get(name, "")


class Capture:
    """Keep the original capture owner; only target commands enter the trusted mobile child."""

    def __init__(self, capture, state, venue):
        self.capture, self.state, self.venue = capture, state, venue

    def __getattr__(self, name):
        return getattr(self.capture, name)

    @property
    def deadline(self):
        return self.capture.deadline

    @deadline.setter
    def deadline(self, value):
        self.capture.deadline = value

    def run(self, argv, cwd, **options):
        if self.venue not in TARGETS or "--target" not in argv:
            return self.capture.run(argv, cwd, **options)
        index = argv.index("--target") + 1
        if (argv[0] != "cargo" or index == len(argv) or argv[index] not in TARGETS[self.venue]
                or argv.count("--target") != 1):
            raise ValueError("unit-mobile-target")
        record = self.capture.directory / ("mobile-" + str(len(self.capture.records)) + ".json")
        record.write_text(json.dumps(dict(argv=argv, machine=self.venue,
            tool=str(self.state / "dinghy/bin/cargo-dinghy"),
            sdk=os.environ.get("ANDROID_HOME", ""),
            java=os.environ.get("JAVA_HOME_17_X64", os.environ.get("JAVA_HOME", "")),
            device=device(self.capture.environment, self.venue))))
        record.chmod(0o600)
        return self.capture.run([sys.executable, str(Path(__file__).with_name("mobile_child.py")),
                                 str(record)], cwd, **options)
