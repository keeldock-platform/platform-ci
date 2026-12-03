"""Once-only affected checks; shared policy is supplied by reviewed control, not descriptors."""

from dataclasses import dataclass

from kit.ci.unit_results.manifest import canonical, validate
from kit.ci.unit_results.matrix import matrix, resolve_row
from .portable import Work, budget_for, execute, pinned_commands

FAMILIES = frozenset(("fmt", "static", "lane", "net", "range", "tsc", "eslint", "python",
                      "deny", "audit", "actionlint", "schema", "trust", "leak"))
ALWAYS = frozenset(("schema", "trust", "leak"))


@dataclass(frozen=True, repr=False)
class Check:
    """Trusted affected owner/lock scope and exact reviewed command binding for one slot."""

    family: str
    scope: str
    commands: list


@dataclass(frozen=True, repr=False)
class Classification:
    """Exhaustive reviewed suite census; independent families have only the shared venue."""

    family: str
    execution: str


@dataclass(frozen=True, repr=False)
class GlobalCheck:
    """Independent full-inventory command recipe and covered inputs from trusted policy owner."""

    commands: list
    covered: frozenset


@dataclass(frozen=True, repr=False)
class Gate:
    """Shared precedes itself; only fresh preflight/plan evidence may release it."""

    identity: dict
    manifest_sha256: str
    outcomes: dict
    row: dict

    def require(self, request):
        if (self.identity != request.identity or self.manifest_sha256 != request.digest
                or self.row != request.row
                or set(self.outcomes) != {"preflight", "plan"}
                or any(value != "success" for value in self.outcomes.values())):
            raise ValueError("unit-shared-prerequisite")


@dataclass(frozen=True, repr=False)
class Policy:
    """Complete shared slot classification from authenticated planner/control composition."""

    checks: dict
    classifications: dict
    global_inputs: frozenset
    global_checks: dict

    def classify(self, entries):
        """Check the whole manifest before producing any executor routing output."""
        seen, families = set(), set()
        if not self.checks:
            raise ValueError("unit-shared-empty")
        valid_slots = {f"s{index:05d}" for index in range(len(entries))}
        if not set(self.checks) <= valid_slots:
            raise ValueError("unit-shared-slot")
        if (type(self.classifications) is not dict or set(self.classifications) != valid_slots
                or type(self.global_inputs) is not frozenset or not self.global_inputs
                or type(self.global_checks) is not dict or set(self.global_checks) != ALWAYS):
            raise ValueError("unit-suite-census")
        for index, entry in enumerate(entries):
            slot = f"s{index:05d}"
            self._classification(slot)
            check = self.checks.get(slot)
            if check is None:
                if entry["Check"] in ("format", "lint", "types"):
                    raise ValueError("unit-shared-unowned")
                continue
            self._check(entry, check, seen)
            if self.classifications[slot].family != check.family:
                raise ValueError("unit-suite-family")
            families.add(check.family)
        if not ALWAYS <= families:
            raise ValueError("unit-shared-required")
        return frozenset(self.checks)

    def _classification(self, slot):
        value = self.classifications[slot]
        if type(value) is not Classification:
            raise ValueError("unit-suite-classification")
        if value.family in FAMILIES:
            if value.execution != "shared" or slot not in self.checks:
                raise ValueError("unit-independent-suite")
        elif (value.family != "source" or slot in self.checks
              or value.execution not in ("native", "portable", "browser")):
            raise ValueError("unit-suite-classification")

    def row(self, manifest):
        """Bind the once-only job to its exact set of canonical L3 singleton rows."""
        slots = self.classify(manifest.data()["plan"]["Selected"])
        rows = [row for row in matrix(manifest)["include"]
                if resolve_row(manifest, row, manifest.sha256)[0][0] in slots]
        return dict(slot="shared", platform="linux-debian", rows=rows)

    def selected(self, request, runtime):
        data = validate(request.manifest, request.identity, request.digest)
        if (request.platform != "linux-debian" or request.batch != "shared"
                or request.row != self.row(request.manifest)):
            raise ValueError("unit-shared-venue")
        entries = data["plan"]["Selected"]
        slots = self.classify(entries)
        work = []
        for index, entry in enumerate(entries):
            slot = f"s{index:05d}"
            if slot in slots:
                budget = budget_for(runtime, slot, ("rust", "node", "policy"))
                commands = pinned_commands(runtime.project, entry["Commands"])
                work.append(Work(slot, budget, commands, _exited))
        return work

    def _check(self, entry, check, seen):
        if (type(check) is not Check or check.family not in FAMILIES
                or type(check.scope) is not str or not check.scope
                or entry["Platform"] != "linux-debian" or entry["Variant"] or entry["Shard"]
                or check.commands != entry["Commands"]):
            raise ValueError("unit-shared-policy")
        key = (check.family, check.scope)
        command_key = (check.family, canonical(check.commands))
        if key in seen or command_key in seen:
            raise ValueError("unit-shared-duplicate")
        seen.add(key)
        seen.add(command_key)
        if check.family in ALWAYS:
            baseline = self.global_checks[check.family]
            if (check.scope != "global" or type(baseline) is not GlobalCheck
                    or type(baseline.covered) is not frozenset
                    or baseline.covered != self.global_inputs
                    or baseline.commands != check.commands
                    or any(value["cwd"] != "." for value in check.commands)):
                raise ValueError("unit-global-coverage")
        else:
            if check.scope in ("*", "all", "workspace", "."):
                raise ValueError("unit-shared-scope")
            for value in entry["Commands"]:
                if any(arg in ("--workspace", "--all") for arg in value["argv"]):
                    raise ValueError("unit-shared-scope")


def _exited(outputs, window):
    """Capture raises on the original nonzero exit; successful check tools may print nothing."""
    if not outputs:
        raise ValueError("unit-shared-empty")


def run(request, gate, runtime, policy):
    """Run the entire affected shared set once, with one source job and one setup."""
    if type(gate) is not Gate or type(policy) not in (Policy, FullPolicy):
        raise ValueError("unit-shared-policy")
    return execute(request, gate, runtime, policy.selected)


@dataclass(frozen=True, repr=False)
class FullPolicy:
    """Run the complete canonical shared set for full campaigns; never affected admission.

    The full composition marks shared work from canonical shared units and declared Linux-only
    format/lint/type checks. No schema/trust/leak recipe is fabricated or labelled by name.
    Every root shared unit remains mandatory, including the source's existing policy enforcers.
    """

    def row(self, manifest):
        from .full import partitions
        return dict(slot="shared", platform="linux-debian",
                    rows=partitions(manifest)["shared"]["include"])

    def selected(self, request, runtime):
        data = validate(request.manifest, request.identity, request.digest)
        if (data["plan"].get("Campaign") != "full" or request.batch != "shared"
                or request.platform != "linux-debian"
                or canonical(request.row) != canonical(self.row(request.manifest))):
            raise ValueError("unit-full-shared-binding")
        work = []
        for index, entry in enumerate(data["plan"]["Selected"]):
            if entry.get("Execution") == "shared":
                slot = f"s{index:05d}"
                if entry.get("Venue") != "linux":
                    raise ValueError("unit-full-shared-venue")
                budget = budget_for(runtime, slot, ("rust", "node", "policy"))
                commands = pinned_commands(runtime.project, entry["Commands"])
                work.append(Work(slot, budget, commands, _exited))
        if not work:
            raise ValueError("unit-full-shared-census")
        return work


def partition(request, policy, routes):
    """Reuse L3's singleton opaque batches, excluding shared slots from every executor.

    routes is private reviewed eligibility keyed by non-shared slot. It distinguishes portable
    Linux from native Linux without inferring eligibility from the platform name or command.
    The original immutable manifest and result slots remain unchanged for final reconciliation.
    """
    data = validate(request.manifest, request.identity, request.digest)
    entries = data["plan"]["Selected"]
    shared = policy.classify(entries)
    expected = {f"s{i:05d}" for i in range(len(entries))} - shared
    if type(routes) is not dict or set(routes) != expected:
        raise ValueError("unit-routing-coverage")
    output = {kind: {"include": []} for kind in ("native", "portable", "browser")}
    for row in matrix(request.manifest)["include"]:
        slot, entry = resolve_row(request.manifest, row, request.digest)[0]
        if slot in shared:
            continue
        kind = routes[slot]
        if (kind != policy.classifications[slot].execution
                or kind not in output or kind == "browser" and entry["Platform"] != "web-linux"
                or kind == "portable" and entry["Platform"] != "linux-debian"
                or kind == "native" and entry["Platform"] == "web-linux"):
            raise ValueError("unit-routing-venue")
        output[kind]["include"].append(row)
    return output
