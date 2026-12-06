"""Connect declared execution to existing provisioning and same-job hosted fences."""

from dataclasses import dataclass
import os
from pathlib import Path
from kit.cache.seed import runtime as seed

from kit.ci.machines import catalog
from kit.ci.unit_execution import declared, native, policy, shared
from kit.ci.unit_execution.context import JobFence
from kit.ci.unit_execution.portable import pinned_commands
from kit.ci.unit_results import matrix
from .bootstrap import ProvisionCapture, owner
from .lifecycle import Lifecycle
from . import browsers, mobile, shared_tools, ui_evidence
from .devices import Devices


@dataclass(repr=False)
class Context:
    capture: object
    state: object
    project: object
    lease: object
    control: object
    planned: tuple
    row: dict
    stages: object
    prerequisites: dict


def _append_path(capture, directory):
    current = capture.environment.get("PATH", os.environ.get("PATH", ""))
    capture.environment["PATH"] = (
        f"{current}{os.pathsep}{directory}" if current else str(directory)
    )


def _safe_pack_dir(project, relative):
    root = project.resolve()
    current = project
    for part in Path(relative).parts:
        current = current / part
        if current.is_symlink():
            return None
    if not current.is_dir() or not current.resolve().is_relative_to(root):
        return None
    return current


def _attach_pack_tools(capture, project, row):
    if row["execution"] == "shared":
        return
    bin_dir = _safe_pack_dir(project, ".ci-tools/bin")
    if bin_dir is not None:
        _append_path(capture, bin_dir)
    cargo_home = _safe_pack_dir(project, ".ci-tools/cargo-home")
    if cargo_home is not None and "CARGO_HOME" not in capture.environment:
        capture.environment["CARGO_HOME"] = str(cargo_home)


def provision(context, devices):
    capture, state, project = context.capture, context.state, context.project
    snapshot, row = context.planned[1], context.row
    venue = row["venue"]
    proxy = ProvisionCapture(capture, venue in catalog.CONTAINERS)
    owner.machine_provision.prepare(proxy, state, venue)
    mobile.install(capture, state, venue)
    browsers.install(capture, state, row)
    browsers.install_wasm_bindgen(capture, state, row)
    devices.prepare()
    seed.attach(capture, project, state, venue)
    if row["execution"] == "shared":
        shared_tools.prepare(context)
    setup = []
    for definition in snapshot["shared"].values():
        pack = definition["packs"].get(row["platform"])
        if pack is not None:
            setup.extend(pack["setup"])
    for argv, directory, seconds in pinned_commands(project, setup):
        with directory.pin() as cwd:
            capture.run(argv, cwd, timeout=seconds or 900)
    _attach_pack_tools(capture, project, row)
    if row["execution"] != "shared":
        if row["platform"] == "web-linux":
            runtime_cargo = project / "runtime/Cargo.toml"
            if runtime_cargo.is_file() and not runtime_cargo.is_symlink():
                capture.run(
                    ["cargo", "+1.99.1", "fetch", "--config", "http.multiplexing=false",
                     "--config", "net.retry=5", "--manifest-path", "runtime/Cargo.toml",
                     "--locked", "--target", "wasm32-unknown-unknown"],
                    project, timeout=600,
                )
        else:
            shared_tools.fetch_cargo_manifests(capture, project)


def run(context):
    capture, state, project = context.capture, context.state, context.project
    lease, control, row = context.lease, context.control, context.row
    plan_request, snapshot, expected = context.planned
    identity = expected.data()["identity"]
    request = policy.Request(expected, identity, expected.sha256, row["slot"], row["platform"], row)
    fence = JobFence(owner, capture, project, request, lease)
    devices = Devices(capture, state, row, {})
    session = Lifecycle(owner, capture, state, project, lease, fence,
                        lambda profiles: provision(context, devices))
    session.attach(context.stages, control, request, devices)
    budgets = {}
    units = {unit["id"]: unit for unit in snapshot["catalogue"]}
    for slot, entry in matrix.resolve_row(expected, row, expected.sha256):
        unit = units[entry["Unit"]]
        devices.variants[slot] = entry["Variant"]
        budgets[slot] = policy.Budget(unit["timeout_seconds"], unit["resources"]["weight"],
            tuple(unit["resources"].get("exclusive", [])), "native-app")
    command_capture = mobile.Capture(capture, state, row["venue"])
    runtime = native.Runtime(project, command_capture, budgets, session)
    gate_type = shared.Gate if row["execution"] == "shared" else native.Gate
    gate = gate_type(identity, expected.sha256, context.prerequisites, row)
    collector = (ui_evidence.Collector(capture, state, project)
                 if row["platform"] == ui_evidence.PLATFORM else None)
    reports = declared.Reports(control, plan_request, snapshot,
                               owner.production_profile, collector)
    result = declared.run(request, gate, runtime, reports)
    return result, session.sealed
