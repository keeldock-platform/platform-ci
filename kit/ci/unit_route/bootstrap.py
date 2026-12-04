"""Unit composition root for the reviewed acquisition, capture and tool owners."""

import os
from pathlib import Path
import shutil
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "kit/ci"))
from kit.ci import three_platform as owner
from kit.ci.unit_execution.canonical import Control

KIT_SHA = "722e93a5c5d6bcea9e0f4aea67bc35ea4c9bf6a4"


def prepare(capture, state):
    kit = state / "public-kit"
    kit.mkdir(mode=0o700)
    for argv in (["git", "init", "--quiet"],
                 ["git", "remote", "add", "origin", "https://github.com/keeldock-platform/ci-kit"],
                 ["git", "fetch", "--quiet", "--no-tags", "--depth=1", "origin", KIT_SHA],
                 ["git", "checkout", "--quiet", "--detach", "FETCH_HEAD"]):
        capture.run(argv, kit, timeout=600)
    if capture.run(["git", "rev-parse", "HEAD"], kit).strip().decode() != KIT_SHA:
        raise ValueError("unit-kit-binding")
    target = kit / "cmd/unit-acquire"
    target.mkdir(mode=0o700)
    for name in ("trusted_acquisition.go", "trusted_acquisition_test.go", "unit_acquisition.go"):
        shutil.copyfile(ROOT / "kit/ci" / name, target / name)
    capture.run(["go", "mod", "verify"], kit, timeout=600)
    capture.run(["go", "test", "-p", "2", "./cmd/unit-acquire"], kit, timeout=600)
    suffix = ".exe" if os.name == "nt" else ""
    for command, binary in (("unit-acquire", "trusted-acquisition"),
                            ("unit-control", "unit-control")):
        capture.run(["go", "build", "-p", "2", "-trimpath", "-mod=readonly", "-o",
                     str(state / (binary + suffix)), "./cmd/" + command], kit, timeout=600)
    return Control(state / ("unit-control" + suffix), capture, state / "owned-source")


def authority(environment):
    if any(environment.get(name, "").lower() in ("1", "true")
           for name in ("RUNNER_DEBUG", "ACTIONS_STEP_DEBUG", "ACTIONS_RUNNER_DEBUG")):
        raise ValueError("unit-debug")
    current = owner.take_authority(environment)
    for name in ("GITHUB_REPOSITORY_ID", "GITHUB_ACTOR", "REVIEWED_WORKFLOW_ID"):
        current[name] = environment.get(name, "")
    for index in range(2, 33):
        if environment.pop(f"SOURCE_READ_{index:02d}", ""):
            raise ValueError("unit-source-slot")
    if (not environment.get("REVIEWED_ACTOR")
            or environment["REVIEWED_ACTOR"] != current["GITHUB_ACTOR"]):
        raise ValueError("unit-actor")
    return current


class ProvisionCapture:
    """Reuse library provisioning under the container's existing root; no sudo setup."""

    def __init__(self, capture, container):
        self.capture, self.container = capture, container

    def __getattr__(self, name):
        return getattr(self.capture, name)

    def run(self, argv, cwd, **options):
        if self.container and argv[:2] == ["sudo", "-n"]:
            argv = argv[2:]
        return self.capture.run(argv, cwd, **options)
