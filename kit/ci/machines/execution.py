"""Opt-in native checks reuse the established capture, lease and sealing owner."""

import json
import os
from pathlib import Path
import shutil
import sys

from diagnostic import execution as diagnostic_execution
from machines import fixture, pipeline
from machines.pipeline import npm


def guarded(capture, project, selection, states, context):
    if all(states.get(key) == "PASS" for key in
           ("helpers", "trusted-wrapper", "acquisition", "toolchains")):
        context.update(sdk=os.environ.get("ANDROID_HOME", ""),
                       java=os.environ.get("JAVA_HOME_17_X64", os.environ.get("JAVA_HOME", "")),
                       states=states)
        run(capture, project, selection, context["stage"], context)


def mobile_project(project, machine):
    app = project / "runtime/apps/test-shell-mobile"
    script = app / "scripts/mobile-ci.sh"
    parents = [project, *script.relative_to(project).parents]
    if (not script.is_file() or script.is_symlink()
            or any((project / parent).is_symlink() for parent in parents)):
        raise ValueError("mobile-ci-script-required")
    return app


def run(capture, project, selection, stage, context):
    machine, source_mode = context["machine"], context["source_mode"]
    if source_mode and selection["target_ids"]:
        diagnostic_execution.run(capture, project, selection, stage)
        if context["states"].get("diagnostic-targets") != "PASS":
            return
    elif machine not in ("ios", "android"):
        pipeline.desktop(capture, project, stage, context)
    if machine in ("ios", "android"):
        mobile(capture, project, machine, stage, context)
    else:
        installed = not selection["target_ids"]
        stage("desktop-smoke",
              lambda: desktop_smoke(capture, project, source_mode, context, installed))


def desktop_smoke(capture, project, source_mode, context, installed=False):
    if source_mode:
        if not installed:
            npm(capture, project / "runtime")
        app = project / "runtime/apps/test-shell-desktop"
        capture.run(["npm", "run", "build"], app / "web", timeout=600)
        capture.run(["cargo", "+1.99.1", "build", "--locked", "--manifest-path",
                     str(app / "src-tauri/Cargo.toml")], project, timeout=1800)
    else:
        app = context["directory"] / "desktop-fixture"
        shutil.copytree(context["root"] / "kit/devlane/fixtures/desktop-tauri-smoke", app)
        fixture.windows_icon(app)
        npm(capture, app)
        capture.run(["npm", "run", "build"], app, timeout=600)
        capture.run(["cargo", "+1.99.1", "build", "--locked"], app / "src-tauri",
                    timeout=1800)


def mobile(capture, project, machine, stage, context):
    app = project / "runtime/apps/test-shell-mobile"
    if not context["source_mode"]:
        app = context["directory"] / "mobile-fixture"
        shutil.copytree(context["root"] / "kit/devlane/fixtures/desktop-tauri-smoke", app)
        (app / "src-tauri/src/lib.rs").write_text(
            '#[cfg_attr(mobile, tauri::mobile_entry_point)]\n'
            'pub fn run() {\n'
            '    tauri::Builder::default().run(tauri::generate_context!())\n'
            '        .expect("public mobile fixture launch failed");\n}\n')
    ready = []

    def prepare():
        if context["source_mode"]:
            mobile_project(project, machine)
            npm(capture, project)
            npm(capture, project / "runtime")
        else:
            npm(capture, app)
        ready.append(True)

    stage("mobile-" + machine + "-ci-script-required", prepare)
    if ready:
        driver = Path(__file__).with_name("mobile_driver.py")
        options = dict(machine=machine, app=str(app), synthetic=not context["source_mode"],
                       sdk=context["sdk"], java=context["java"])
        stage("mobile-" + machine + "-build-launch-smoke",
              lambda: capture.run([sys.executable, str(driver), json.dumps(options)], app,
                                  timeout=2700))


def required(selection, machine, source_mode):
    stages = {"helpers", "trusted-wrapper", "acquisition", "toolchains"}
    if source_mode:
        stages.add("source-close")
    if selection["target_ids"]:
        stages |= diagnostic_execution.required_stages(selection)
    if machine in ("ios", "android"):
        stages |= {"mobile-" + machine + "-ci-script-required",
                   "mobile-" + machine + "-build-launch-smoke"}
    else:
        stages.add("desktop-smoke")
        if not selection["target_ids"]:
            stages |= pipeline.stages(source_mode, machine)
    return stages
