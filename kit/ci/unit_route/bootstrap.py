"""Unit composition root for the reviewed acquisition, capture and tool owners."""

import os
from pathlib import Path
import shutil
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "kit/ci"))
from kit.ci import three_platform as owner
from kit.ci.unit_execution.canonical import Control
from . import design_corpus

KIT_SHA = "6970cf7bb1f06770ea610da4b192318038b43c88"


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
    sources = {"unit_acquisition.go": "acquisition.go",
               "unit_acquisition_test.go": "acquisition_test.go"}
    for name in ("trusted_acquisition.go", "trusted_acquisition_test.go", *sources):
        source = ROOT / "kit/ci" / name
        if name in sources:
            source = Path(__file__).with_name(sources[name])
        shutil.copyfile(source, target / name)
    capture.run(["go", "mod", "verify"], kit, timeout=600)
    capture.run(["go", "test", "-p", "2", "./cmd/unit-acquire"], kit, timeout=600)
    suffix = ".exe" if os.name == "nt" else ""
    for command, binary in (("unit-acquire", "trusted-acquisition"),
                            ("unit-control", "unit-control")):
        capture.run(["go", "build", "-p", "2", "-trimpath", "-mod=readonly", "-o",
                     str(state / (binary + suffix)), "./cmd/" + command], kit, timeout=600)
    control = Control(state / ("unit-control" + suffix), capture, state / "owned-source")
    protect_capture(control, capture, state)
    return control


def protect_capture(control, capture, state):
    """Replace the bootstrap capture with the owner-created private one at the same path.

    The acquisition owner writes its sink under state/capture, so the private directory
    keeps that exact name and the sink stays inside the sealed capture.
    """
    private = state / "private"
    if control.call("private-dir", dict(path=str(private))) != {"path": str(private)}:
        raise ValueError("unit-capture-custody")
    staging = capture.directory.with_name("capture-bootstrap")
    target = capture.directory
    target.rename(staging)
    capture.directory = staging
    if control.call("private-dir", dict(path=str(target))) != {"path": str(target)}:
        raise ValueError("unit-capture-custody")
    for path in staging.iterdir():
        # A new file inherits the owner-made private ACL; copyfile could carry foreign ACEs.
        (target / path.name).write_bytes(path.read_bytes())
        (target / path.name).chmod(0o600)
    shutil.rmtree(staging)
    capture.directory = target
    shutil.rmtree(capture.test_root)
    capture.test_root = private / "test-root"
    capture.environment["KEELDOCK_POLICY_TEST_ROOT"] = str(capture.test_root)
    # Every directory under private comes from the owner: Python's mkdir(0o700) adds
    # SYSTEM and Administrators ACEs on Windows, which private-tree refuses.
    if control.call("private-dir", dict(path=str(capture.test_root))) != {
            "path": str(capture.test_root)}:
        raise ValueError("unit-capture-custody")
    control.call("private-tree", dict(path=str(private)))


def authority(environment):
    if any(environment.get(name, "").lower() in ("1", "true")
           for name in ("RUNNER_DEBUG", "ACTIONS_STEP_DEBUG", "ACTIONS_RUNNER_DEBUG")):
        raise ValueError("unit-debug")
    current = owner.take_authority(environment)
    for name in ("GITHUB_REPOSITORY_ID", "GITHUB_ACTOR", "GITHUB_TRIGGERING_ACTOR",
                 "REVIEWED_WORKFLOW_ID"):
        current[name] = environment.get(name, "")
    for index in range(2, 33):
        if environment.pop(f"SOURCE_READ_{index:02d}", ""):
            raise ValueError("unit-source-slot")
    if (not environment.get("REVIEWED_ACTOR")
            or environment["REVIEWED_ACTOR"] != current["GITHUB_ACTOR"]
            or environment["REVIEWED_ACTOR"] != current["GITHUB_TRIGGERING_ACTOR"]):
        raise ValueError("unit-actor")
    current["design_contract"] = design_corpus.take(environment)
    return current


class ProvisionCapture:
    """Reuse library provisioning; strip sudo only when already running as uid 0."""

    def __init__(self, capture, container):
        self.capture, self.container = capture, container

    def __getattr__(self, name):
        return getattr(self.capture, name)

    def run(self, argv, cwd, **options):
        if (self.container and argv[:2] == ["sudo", "-n"]
                and getattr(os, "geteuid", lambda: 1)() == 0):
            argv = argv[2:]
        return self.capture.run(argv, cwd, **options)
