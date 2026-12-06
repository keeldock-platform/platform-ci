"""Observe existing same-job owners and encode their actual results before owner sealing."""

from contextlib import contextmanager
from datetime import datetime, timezone
from kit.cache.seed import runtime as seed

from kit.ci.unit_execution.session import Session
from kit.ci.unit_results import manifest, matrix
from .bootstrap import owner


def now():
    return datetime.now(timezone.utc).isoformat()


class Stages:
    def __init__(self):
        self.values = {}

    @contextmanager
    def observe(self, slot):
        if slot in self.values:
            raise ValueError("unit-stage-reuse")
        value = dict(slot=slot, state="failed", failure_class="harness",
                     started_at=now(), completed_at=None)
        self.values[slot] = value
        try:
            yield
            value.update(state="passed", failure_class=None)
        finally:
            value["completed_at"] = now()


class Lifecycle(Session):
    def attach(self, stages, control, request, devices=None):
        self.stages, self.control, self.work_request = stages, control, request
        self.devices = devices
        self.check_started = None

    def authorize(self, request):
        super().authorize(request)
        self.fence.record()

    def prepare(self, profiles):
        with self.stages.observe("setup"):
            super().prepare(profiles)
            self.fence.record()
        self.check_started = now()

    def slot(self, slot):
        """Boot the device this slot's variant needs, before its commands and deadline start."""
        if self.devices is not None:
            self.devices.activate(slot)

    def close_authority(self):
        self.check_completed = now()
        with self.stages.observe("cleanup"):
            try:
                if self.devices is not None:
                    self.devices.close()
            finally:
                super().close_authority()
            if self.project.exists() or self.lease.record.get("release_complete") is not True:
                raise ValueError("unit-source-cleanup")
            owner.remove_tree(self.capture.test_root)
            self.capture.test_root.mkdir(mode=0o700)
            seed.cleanup(self.capture)
            for name in ("private/seed-cargo", "private/graph-audit", "private/design-contract"):
                path = self.directory / name
                if path.exists():
                    owner.remove_tree(path)

    def seal(self, outcomes):
        request = self.work_request
        with self.stages.observe("finalizer"):
            manifest.validate(request.manifest, request.identity, request.digest)
            selected = matrix.resolve_row(request.manifest, request.row, request.digest)
            if (len(outcomes) != len(selected) or {item["slot"] for item in outcomes}
                    != {slot for slot, _ in selected} or self.check_started is None):
                raise ValueError("unit-observed-work")
        records = []
        for outcome in outcomes:
            passed = outcome["state"] == "passed"
            checks = dict(slot="checks", state="passed" if passed else "failed",
                          failure_class=None if passed else "product",
                          started_at=self.check_started, completed_at=self.check_completed)
            stages = [dict(value, platform=request.platform)
                      for value in [*self.stages.values.values(), checks]]
            records.append(self.control.call("result", dict(identity=request.identity,
                work=manifest.work_binding(request.manifest, outcome["slot"]),
                platform=request.platform, stages=stages, exit_code=0 if passed else 7)))
        payload = manifest.canonical(dict(row=request.row, results=records))
        owner.write(self.capture.directory / "unit-results.json", payload.decode())
        # finalizer above observes reconciliation, not this future encryption. Artifact/API
        # checks independently require completed sealing and a successful provider job.
        owner.seal(self.capture, self.directory, owner.RECIPIENT,
                   dict(identity=request.identity, manifest_sha256=request.digest))
        self.sealed = True
