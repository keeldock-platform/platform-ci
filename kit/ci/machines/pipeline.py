"""Fixed full-pipeline stages for desktop machines outside the original three.

Stage names, order and checks match the default pipeline in three_platform.py:
capture probe, locked Rust format/check/clippy/test for both workspaces, then Node
typecheck and tests. Linux-only browser qualification, offline Cargo and its
provisioning receipt remain exclusive to the original Linux machine.
"""

import os
import sys

import production_profile
from runtime_format import driver as runtime_format

SCOPES = ("root", "runtime")
VERBS = (("format", ["fmt", "--all", "--check"]),
         ("check", ["check", "--workspace", "--all-targets", "--locked"]),
         ("clippy", ["clippy", "--workspace", "--all-targets", "--locked", "--",
                     "-D", "warnings"]),
         ("test", ["test", "--workspace", "--locked", "--no-fail-fast"]))
NODE_SCOPES = ("kit", "host", "shell")


def npm(capture, project):
    capture.run(["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"], project,
                timeout=600)


def native(capture, cwd, args, verb):
    if verb == "format":
        return runtime_format.check(capture, cwd)
    result = capture.run(["cargo", "+1.99.1", *args], cwd, timeout=1800)
    if verb == "test":
        production_profile.rust_nonzero(result)


def rust(capture, project, stage):
    for scope, cwd in (("root", project), ("runtime", project / "runtime")):
        for verb, args in VERBS:
            stage(scope + "-" + verb,
                  lambda cwd=cwd, args=args, verb=verb: native(capture, cwd, args, verb))


def synthetic_node(capture, project, stage):
    stage("node-install", lambda: npm(capture, project))
    for scope in NODE_SCOPES:
        stage(scope + "-typecheck", lambda scope=scope: capture.run(
            ["node", "node_modules/typescript/bin/tsc", "--noEmit", scope + "/index.ts"],
            project))
        stage(scope + "-test", lambda scope=scope: capture.run(
            ["node", "--test", scope + "/test.mjs"], project))


def source_node(capture, project, stage):
    scopes = {}
    stage("node-profile", lambda: scopes.update(
        production_profile.node_checks(capture, project, stage)))
    if os.name == "nt":
        stage("windows-profile",
              lambda: production_profile.windows_checks(capture, project, stage))
    stage("reports", lambda: production_profile.collect_reports(capture, project, scopes))


def desktop(capture, project, stage, context):
    if context["source_mode"]:
        stage("node-install", lambda: npm(capture, project))
        stage("runtime-node-install", lambda: npm(capture, project / "runtime"))
        stage("capture", lambda: capture.run([sys.executable, "-c", "print('capture')"],
                                             context["directory"]))
        rust(capture, project, stage)
        source_node(capture, project, stage)
    else:
        stage("capture", context["probe"])
        rust(capture, project, stage)
        synthetic_node(capture, project, stage)


def stages(source_mode, machine):
    """Every stage a desktop machine must record for completion."""
    rust_stages = {scope + "-" + verb for scope in SCOPES for verb, args in VERBS}
    node = {scope + suffix for scope in NODE_SCOPES for suffix in ("-typecheck", "-test")}
    common = {"capture", "node-install"} | rust_stages | node
    if not source_mode:
        return common
    extra = {"runtime-node-install", "node-profile", "reports"}
    if machine.startswith("windows"):
        extra |= WINDOWS
    return common | extra


WINDOWS = {"windows-profile", "windows-lease", "windows-hold"}
LINUX = {"linux-inputs", "cargo-fetch", "browser-profile", "browser-build",
         "browser-qualification"}


def original_source_stages(machine):
    """Stages the unchanged default pipeline records in source mode for one original machine."""
    base = {"helpers", "trusted-wrapper", "acquisition", "toolchains", "source-close"}
    required = base | stages(True, machine)
    return required | LINUX if machine == "linux" else required
