"""Captured native Cargo tests for a validated diagnostic selection."""

import platform

import linux_qualification
import production_profile
from diagnostic import target_map


def prepare(capture, directory):
    # Native desktop crates may link GTK/WebKit even when only Rust tests run.
    if platform.system() == "Linux":
        capture.run(["sudo", "-n", "apt-get", "update"], directory, timeout=300)
        capture.run(["sudo", "-n", "env", "DEBIAN_FRONTEND=noninteractive", "apt-get",
                     "install", "-y", "--no-install-recommends",
                     *linux_qualification.TAURI_APT_PACKAGES], directory, timeout=600)
    capture.run(["rustup", "toolchain", "install", "1.99.1", "--profile", "minimal"],
                directory, timeout=600)
    assert b"1.99.1" in capture.run(["cargo", "+1.99.1", "--version"], directory)


def command(target):
    return ["cargo", "+1.99.1", "test", "--locked", "--no-fail-fast",
            "-p", target["crate"], *target["args"]]


def run(capture, project, selection, stage):
    resolved = []

    def resolve():
        target_map.resolve(project, selection, capture)
        resolved.append(True)

    stage("diagnostic-targets", resolve)
    if not resolved:
        return
    for index, target in enumerate(selection["targets"]):
        cwd = project if target["workspace"] == "root" else project / "runtime"
        argv = command(target)
        stage("diagnostic-test-" + str(index + 1),
              lambda cwd=cwd, argv=argv: production_profile.rust_nonzero(
                  capture.run(argv, cwd, timeout=1800)))


def required_stages(selection):
    return {"helpers", "trusted-wrapper", "acquisition", "toolchains", "source-close",
            "diagnostic-targets"} | {
        "diagnostic-test-" + str(index + 1) for index in range(len(selection["target_ids"]))}
