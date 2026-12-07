"""Production full rows run unchanged descriptor commands and maintained report validators."""

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import re

from .native import Gate
from .portable import Work, budget_for, entries, execute, pinned_commands
from .shared import Gate as SharedGate
from .ui_evidence import EvidenceInput

ENTRY_FIELDS = frozenset(("ID", "Unit", "Check", "Platform", "Variant", "Shard",
                          "Commands", "Tests"))


def _project(entry, check):
    selected = set()
    for command in entry["Commands"]:
        arguments = command["argv"]
        for index, argument in enumerate(arguments):
            if argument.startswith("--project="):
                selected.add(argument.removeprefix("--project="))
            if argument == "--project":
                if index + 1 == len(arguments):
                    raise ValueError("unit-declared-project")
                selected.add(arguments[index + 1])
    if not selected and entry["Variant"]:
        variants = [variant for variant in check["variants"] if variant["id"] == entry["Variant"]]
        if len(variants) != 1 or not variants[0].get("axes", {}).get("browser"):
            raise ValueError("unit-declared-project")
        selected.add(variants[0]["axes"]["browser"])
    if len(selected) > 1 or "" in selected:
        raise ValueError("unit-declared-project")
    return next(iter(selected)) if selected else None


def _fresh(root, name, window):
    path = Path(name)
    if path.is_absolute() or ".." in path.parts or re.search(r"[\\:\x00\r\n]", name):
        raise ValueError("unit-declared-report")
    path = root / path
    current = root
    for part in Path(name).parts:
        current = current / part
        if current.is_symlink():
            raise ValueError("unit-declared-report")
    if (not path.resolve().is_relative_to(root) or path.is_symlink() or not path.is_file()
            or path.stat().st_size > 8 * 1024 * 1024 or path.stat().st_mtime < window[0]):
        raise ValueError("unit-declared-report")
    return path.read_bytes()


@dataclass(repr=False)
class Reports:
    """Canonical catalogue comes from unit-control plan before any source command executes."""

    control: object
    plan_request: dict
    snapshot: dict
    browser_owner: object
    ui_evidence: object = None

    def junit(self, entry, window):
        result = self.control.call("reports", dict(plan=self.plan_request,
            entry={key: entry[key] for key in ENTRY_FIELDS},
            started_at=datetime.fromtimestamp(window[0], timezone.utc).isoformat()))
        if (type(result) is not dict or set(result) != {"tests"}
                or type(result["tests"]) is not int or result["tests"] < 0
                or entry["Check"] not in ("format", "lint", "types") and not result["tests"]):
            raise ValueError("unit-declared-tests")

    def verifier(self, entry, slot=""):
        units = [unit for unit in self.snapshot["catalogue"] if unit["id"] == entry["Unit"]]
        if len(units) != 1 or entry["Check"] not in units[0]["checks"]:
            raise ValueError("unit-declared-catalogue")
        check = units[0]["checks"][entry["Check"]]
        root = Path(self.snapshot["origins"][entry["Unit"]]).resolve()
        def verify(outputs, window):
            reports = [_fresh(root, name, window) for name in check["reports"]]
            if not reports:
                if entry["Check"] not in ("format", "lint", "types"):
                    raise ValueError("unit-declared-tests")
                return
            if all(raw.lstrip().startswith(b"<") for raw in reports):
                self.junit(entry, window)
                return
            if not all(raw.lstrip().startswith(b"{") for raw in reports):
                raise ValueError("unit-declared-report")
            selected = _project(entry, check)
            counts = [self.browser_owner.browser_results(raw, *window, selected_project=selected)
                      for raw in reports]
            if not counts or any(not sum(value.values()) for value in counts):
                raise ValueError("unit-declared-tests")
            if self.ui_evidence is not None:
                self.ui_evidence(EvidenceInput(slot, entry, check, root, reports, window, counts))
        return verify

    def selected(self, request, runtime):
        selected = entries(request)
        work = []
        for slot, entry in selected:
            root = Path(self.snapshot["origins"][entry["Unit"]]).resolve()
            sources = self.plan_request["sources"].values()
            owned = {Path(source["Root"]).resolve() for source in sources}
            if root not in owned:
                raise ValueError("unit-declared-source")
            budget = budget_for(runtime, slot, ("rust", "node", "native-app", "policy", "browser"))
            commands = pinned_commands(root, entry["Commands"])
            work.append(Work(slot, budget, commands, self.verifier(entry, slot)))
        return work


def run(request, gate, runtime, reports):
    """Run unchanged descriptor commands with canonical report and optional UI evidence owners."""
    if type(gate) not in (Gate, SharedGate) or type(reports) is not Reports:
        raise ValueError("unit-declared-owner")
    return execute(request, gate, runtime, reports.selected)
