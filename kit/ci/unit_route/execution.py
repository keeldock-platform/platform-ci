"""Connect declared execution to existing provisioning and same-job hosted fences."""

from dataclasses import dataclass
from kit.cache.seed import runtime as seed

from kit.ci.machines import catalog
from kit.ci.unit_execution import declared, native, policy, shared
from kit.ci.unit_execution.context import JobFence
from kit.ci.unit_execution.portable import pinned_commands
from kit.ci.unit_results import matrix
from .bootstrap import ProvisionCapture, owner
from .lifecycle import Lifecycle
from . import browsers, mobile, ui_evidence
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


def provision(context, devices):
    capture, state, project = context.capture, context.state, context.project
    snapshot, row = context.planned[1], context.row
    venue = row["venue"]
    proxy = ProvisionCapture(capture, venue in catalog.CONTAINERS)
    owner.machine_provision.prepare(proxy, state, venue)
    mobile.install(capture, state, venue)
    browsers.install(capture, state, row)
    devices.prepare()
    seed.attach(capture, project, state, venue)
    setup = []
    for definition in snapshot["shared"].values():
        pack = definition["packs"].get(row["platform"])
        if pack is not None:
            setup.extend(pack["setup"])
    for argv, directory, seconds in pinned_commands(project, setup):
        with directory.pin() as cwd:
            capture.run(argv, cwd, timeout=seconds or 900)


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
