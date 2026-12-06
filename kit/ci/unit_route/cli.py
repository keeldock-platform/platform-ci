"""Manual route entry: private same-job planning, declared work, owner sealing and safe receipts."""

import json
import os
from pathlib import Path
import shutil
import signal
import sys
import tempfile
import time
from kit.cache.seed import runtime as seed

from kit.ci.machines.catalog import CONTAINERS, TIMEOUTS
from kit.ci.nightly import schedule
from kit.ci.unit_execution.context import JobFence
from kit.ci.unit_execution.policy import Request
from kit.ci.unit_results import manifest, matrix
from . import bootstrap, design_corpus, drift, execution, planning, ui_evidence
from .bootstrap import owner
from .lifecycle import Stages


def interrupted(signum, frame):
    raise RuntimeError("unit-cancelled")


def inputs(control):
    value = schedule.resolve_inputs(os.environ)
    schedule.enforce_release_freeze(os.environ, value)
    control.call("request", dict(ref=os.environ["GITHUB_REF_NAME"], inputs=value))
    return value


def prerequisites(mode):
    needs = json.loads(os.environ["UNIT_NEEDS"])
    names = {"preflight", "plan"} if mode == "shared" else {"preflight", "plan", "shared"}
    if not names <= set(needs) or any(needs[name].get("result") != "success" for name in names):
        raise ValueError("unit-prerequisites")
    return {name: needs[name]["result"] for name in names}


def publish_receipt(output, expected, row):
    receipt = dict(binding=planning.public_binding(expected), row=row, outcome="success")
    (output / "receipt.json").write_bytes(manifest.canonical(receipt))


def resolve(expected, mode):
    if expected.sha256 != os.environ["UNIT_MANIFEST_SHA256"]:
        raise ValueError("unit-manifest-binding")
    row = json.loads(os.environ["UNIT_ROW"])
    matrix.resolve_row(expected, row, expected.sha256)
    if (row["execution"] == "shared") != (mode == "shared"):
        raise ValueError("unit-phase")
    return row


def execute(mode, capture, state, authority, stages):
    lease, sealed = None, False
    expected, row, completed = None, None, False
    design_secrets = {}
    try:
        seed_secrets = authority.pop("seed", {})
        design_secrets = authority.pop("design_contract", {})
        with stages.observe("preflight"):
            control = bootstrap.prepare(capture, state)
            request = inputs(control)
            if mode in ("shared", "execute"):
                seed.restore(owner, capture, state, seed_secrets, control)
            seed_secrets.clear()
        if mode == "preflight":
            owner.seal(capture, state, owner.RECIPIENT, dict(kind="unit-preflight"))
            return None, None, True, True
        with stages.observe("acquire"):
            mapping = authority["SOURCE_MAP"]
            owner.write(state / "source-map.private.json", mapping)
            lease = owner.SourceLease(capture, state, authority)
            project = lease.acquire()
        with stages.observe("plan"):
            planned = planning.snapshot(control, project, state, request)
            expected = planned[2]
            if mode != "plan":
                row = resolve(expected, mode)
        if mode == "plan":
            with stages.observe("drift"):
                drift.verify(capture, project, planned[1])
            row = planning.routing(expected)["shared"]["include"][0]["work"]
            request = Request(expected, expected.data()["identity"], expected.sha256,
                              row["slot"], row["platform"], row)
            JobFence(owner, capture, project, request, lease).record()
            lease.close()
            owner.seal(capture, state, owner.RECIPIENT,
                       dict(identity=expected.data()["identity"], manifest_sha256=expected.sha256))
            return expected, None, True, True
        if mode == "execute" and row["platform"] == ui_evidence.PLATFORM and design_secrets:
            with stages.observe("acquire"):
                design_corpus.provision(capture, state, design_secrets)
        design_secrets.clear()
        context = execution.Context(capture, state, project, lease, control, planned,
                                    row, stages, prerequisites(mode))
        result, sealed = execution.run(context)
        completed = result["passed"]
    finally:
        design_secrets.clear()
        authority.clear()
        if lease is not None and not (lease.record or {}).get("lease_reaped"):
            lease.close()
        marker = state / "source-map.private.json"
        if marker.exists():
            marker.unlink()
    return expected, row, completed, sealed


def failed_line(stages, failure):
    """Fixed vocabulary only: stage slot names and exception class names, never messages."""
    failed = [name for name, value in stages.values.items() if value["state"] == "failed"]
    detail = " ".join(failure) or "none"
    return "UNIT_ROUTE_FAILED stage=" + (failed[0] if failed else "none") + " error=" + detail


def dispose(capture, state, output, sealed):
    try:
        seed.cleanup(capture)
        if (state / "upload/diagnostics.age").is_file():
            shutil.copyfile(state / "upload/diagnostics.age", output / "diagnostics.age")
        if capture.test_root.exists():
            owner.remove_tree(capture.test_root)
        for private_dir in ("private/graph-audit", "private/design-contract"):
            target = state / private_dir
            if target.exists():
                owner.remove_tree(target)
        if sealed and capture.directory.exists():
            owner.remove_tree(capture.directory)
        return True
    except Exception:
        return False


def publish(mode, expected, row, output):
    if mode == "plan":
        binding = planning.public_binding(expected)
        planning.publish(dict(planning.routing(expected),
                              manifest_sha256=binding["manifest_sha256"],
                              source_sha=binding["source_sha"],
                              base_sha=binding["base_sha"]),
                         os.environ["GITHUB_OUTPUT"])
    elif mode in ("shared", "execute"):
        publish_receipt(output, expected, row)


def _seal_failure(capture, state, failure):
    if not capture.directory.exists() or (state / "upload").exists():
        return False
    try:
        owner.write(capture.directory / "route-failure.json", '{"state":"failed"}')
        owner.seal(capture, state, owner.RECIPIENT, dict(kind="unit-route-failure"))
        return True
    except Exception as error:
        failure.append("seal:" + type(error).__name__)
        return False


def _drop_container_root(mode):
    """Re-exec container execute jobs as unprivileged uid 1001 so Linux DAC checks hold."""
    if (mode != "execute" or sys.platform != "linux"
            or not hasattr(os, "geteuid") or os.geteuid() != 0
            or os.environ.get("VALIDATION_MACHINE", "") not in CONTAINERS):
        return
    import pwd
    entry = pwd.getpwnam("ci")
    if entry.pw_uid != 1001:
        raise ValueError("unit-container-uid")
    for directory in (Path(os.environ["RUNNER_TEMP"]), Path(os.environ["GITHUB_WORKSPACE"])):
        if directory.exists() and directory.stat().st_uid == 0:
            os.chown(directory, entry.pw_uid, entry.pw_gid)
    os.execvp("sudo", [
        "sudo", "-n", "-E", "-H", "-u", "ci", "--",
        "env", f"PATH={os.environ.get('PATH', '')}",
        sys.executable, "-B", "-m", "kit.ci.unit_route.cli", mode,
    ])


def main():
    if (os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"):
        print("UNIT_ROUTE_HOSTED_ONLY")
        return 2
    os.umask(0o077)
    if len(sys.argv) != 2 or sys.argv[1] not in ("preflight", "plan", "shared", "execute"):
        return 2
    mode = sys.argv[1]
    _drop_container_root(mode)
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)
    state = Path(tempfile.mkdtemp(prefix="unit-route-", dir=os.environ["RUNNER_TEMP"])).resolve()
    capture = owner.Capture(state / "capture")
    if mode in ("shared", "execute"):
        venue = json.loads(os.environ["UNIT_ROW"])["venue"]
        capture.deadline = min(capture.deadline, time.monotonic() + TIMEOUTS[venue][0] * 60 - 300)
    output = Path(os.environ["GITHUB_WORKSPACE"]) / "unit-output"
    output.mkdir(mode=0o700)
    sealed, completed = False, False
    expected, row = None, None
    authority = {}
    seed_secrets = {}
    stages, failure = Stages(), []
    try:
        seed_secrets = seed.take(os.environ)
        authority = bootstrap.authority(os.environ)
        authority["seed"] = seed_secrets
        expected, row, completed, sealed = execute(mode, capture, state, authority, stages)
    except Exception as error:
        completed, failure = False, [type(error).__name__]
    finally:
        authority.clear()
        seed_secrets.clear()
        if not sealed:
            completed = False
            sealed = _seal_failure(capture, state, failure)
        if not dispose(capture, state, output, sealed):
            completed = False
    if not completed or not sealed:
        print(failed_line(stages, failure))
        return 1
    publish(mode, expected, row, output)
    print("UNIT_ROUTE_COMPLETED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
