"""Synthetic execution controls; these do not establish hosted security qualification."""

from pathlib import Path
import time

from kit.ci.unit_results.tests import factory as results
from kit.ci.unit_results import manifest
from kit.ci.unit_results.matrix import matrix
from kit.ci.unit_execution.native import Gate, Runtime
from kit.ci.unit_execution.policy import Budget, Request


class Capture:
    def __init__(self):
        self.records = []
        self.deadline = time.monotonic() + 100
        self.fail = False

    def run(self, argv, cwd, timeout):
        self.records.append(dict(argv=argv, cwd=str(cwd), timeout=timeout,
                                 exit=7 if self.fail else 0, cleanup_complete=True))
        if self.fail:
            raise AssertionError()


class Hooks:
    def __init__(self):
        self.events = []
        self.fail = ""
        self.current_calls = 0

    def event(self, name):
        self.events.append(name)
        if name == self.fail:
            raise ValueError("synthetic")

    def authorize(self, request):
        self.event("authorize")

    def prepare(self, profiles):
        self.profiles = profiles
        self.event("prepare")

    def current(self):
        self.current_calls += 1
        self.event("current")

    def close_authority(self):
        self.event("close")

    def seal(self, outcomes):
        self.sealed = outcomes
        self.event("seal")

    def cleanup(self):
        self.event("cleanup")


def setup(root, count=2, batch_size=None):
    project = Path(root).resolve() / "project"
    project.mkdir()
    (project / "sample").mkdir()
    expected = results.manifest(count)
    rows = matrix(expected) if batch_size is None else matrix(expected, batch_size=batch_size)
    row = rows["include"][0]
    request = Request(expected, results.identity(), expected.sha256,
                      row["slot"], row["platform"], dict(row))
    gate = Gate(results.identity(), expected.sha256,
                dict(preflight="success", plan="success", shared="success"), dict(row))
    budgets = {f"s{i:05d}": Budget(30, exclusive=("sample-resource",)) for i in range(count)}
    return request, gate, Runtime(project, Capture(), budgets, Hooks())


def replace_plan(request, plan):
    expected = manifest.build(plan, request.identity, results.classification())
    rows = matrix(expected, batch_size=request.row["batch_size"])["include"]
    row = next(row for row in rows if row["slot"] == request.batch)
    return Request(expected, request.identity, expected.sha256,
                   row["slot"], row["platform"], dict(row))
