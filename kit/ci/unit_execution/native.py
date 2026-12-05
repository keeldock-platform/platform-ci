"""Exact native batches inside an already acquired, credential-free source boundary."""

from dataclasses import dataclass
import time

from .policy import selected

REQUIRED = frozenset(("preflight", "plan", "shared"))


@dataclass(repr=False)
class Runtime:
    """Composition supplies existing capture and trusted lifecycle owners, never descriptors."""

    project: object
    capture: object
    budgets: dict
    hooks: object
    capacity: int = 2


@dataclass(frozen=True, repr=False)
class Gate:
    """Fresh shared prerequisite evidence authenticated in the same source-bearing job."""

    identity: dict
    manifest_sha256: str
    outcomes: dict
    row: dict

    def require(self, request):
        if (self.identity != request.identity or self.manifest_sha256 != request.digest
                or self.row != request.row
                or set(self.outcomes) != REQUIRED
                or any(value != "success" for value in self.outcomes.values())):
            raise ValueError("unit-prerequisite")


def _invoke(runtime, commands, budget):
    capture = runtime.capture
    original = capture.deadline
    capture.deadline = min(original, time.monotonic() + budget.seconds)
    try:
        for argv, directory, seconds in commands:
            runtime.hooks.current()
            with directory.pin() as cwd:
                capture.run(argv, cwd, timeout=min(seconds or budget.seconds, budget.seconds))
    finally:
        capture.deadline = original


def _execute(runtime, work):
    outcomes = []
    failed = False
    for slot, budget, commands in work:
        if failed:
            outcomes.append(dict(slot=slot, state="blocked", records=[]))
            continue
        start = len(runtime.capture.records)
        state = "passed"
        try:
            runtime.hooks.current()
            _invoke(runtime, commands, budget)
        except Exception:
            state, failed = "failed", True
        records = runtime.capture.records[start:]
        outcomes.append(dict(slot=slot, state=state, records=records))
    return outcomes


def run(request, gate, runtime):
    """Return private execution evidence; only the canonical owner emits result-v1 envelopes.

    Hooks must authenticate freshness, revoked credentials and the platform boundary before
    prepare. Serial execution shares setup and holds all resource groups through owned cleanup.
    No raw exception or command metadata is emitted to a public log or workflow output.
    """
    outcomes, failures = [], []
    try:
        gate.require(request)
        project = runtime.project.absolute()
        if project != project.resolve():
            raise ValueError("unit-source-root")
        work = selected(request, project, runtime.budgets, runtime.capacity)
        runtime.hooks.authorize(request)
        profiles = frozenset(budget.profile for _, budget, _ in work)
        runtime.hooks.prepare(profiles)
        outcomes = _execute(runtime, work)
        runtime.hooks.current()
    except Exception:
        failures.append("execution")
    finally:
        _finalize(runtime, outcomes, failures)
    passed = bool(outcomes) and all(item["state"] == "passed" for item in outcomes)
    return dict(passed=passed and not failures, outcomes=outcomes, failures=failures)


def _finalize(runtime, outcomes, failures):
    try:
        runtime.hooks.close_authority()
    except Exception:
        failures.append("authority-close")
    try:
        if not failures:
            runtime.hooks.seal(outcomes)
    except Exception:
        failures.append("seal")
    finally:
        try:
            runtime.hooks.cleanup()
        except Exception:
            failures.append("cleanup")
