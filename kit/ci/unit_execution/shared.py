"""Once-only affected checks; shared policy is supplied by reviewed control, not descriptors."""

from dataclasses import dataclass

from kit.ci.unit_results.manifest import validate
from kit.ci.unit_results.matrix import matrix, resolve
from .policy import command
from .portable import Work, budget_for, execute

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
class Gate:
    """Shared precedes itself; only fresh preflight/plan evidence may release it."""

    identity: dict
    manifest_sha256: str
    outcomes: dict

    def require(self, request):
        if (self.identity != request.identity or self.manifest_sha256 != request.digest
                or set(self.outcomes) != {"preflight", "plan"}
                or any(value != "success" for value in self.outcomes.values())):
            raise ValueError("unit-shared-prerequisite")


@dataclass(frozen=True, repr=False)
class Policy:
    """Complete shared slot classification from authenticated planner/control composition."""

    checks: dict

    def classify(self, entries):
        """Check the whole manifest before producing any executor routing output."""
        seen, families = set(), set()
        if not self.checks:
            raise ValueError("unit-shared-empty")
        valid_slots = {f"s{index:05d}" for index in range(len(entries))}
        if not set(self.checks) <= valid_slots:
            raise ValueError("unit-shared-slot")
        for index, entry in enumerate(entries):
            slot = f"s{index:05d}"
            check = self.checks.get(slot)
            if check is None:
                if entry["Check"] in ("format", "lint", "types"):
                    raise ValueError("unit-shared-unowned")
                continue
            self._check(entry, check, seen)
            families.add(check.family)
        if not ALWAYS <= families:
            raise ValueError("unit-shared-required")
        return frozenset(self.checks)

    def selected(self, request, runtime):
        data = validate(request.manifest, request.identity, request.digest)
        if request.platform != "linux-debian" or request.batch != "shared":
            raise ValueError("unit-shared-venue")
        entries = data["plan"]["Selected"]
        slots = self.classify(entries)
        work = []
        for index, entry in enumerate(entries):
            slot = f"s{index:05d}"
            if slot in slots:
                budget = budget_for(runtime, slot, ("rust", "node", "policy"))
                commands = [command(runtime.project, value) for value in entry["Commands"]]
                work.append(Work(slot, budget, commands, _exited))
        return work

    def _check(self, entry, check, seen):
        if (type(check) is not Check or check.family not in FAMILIES
                or type(check.scope) is not str or not check.scope
                or entry["Platform"] != "linux-debian" or entry["Variant"] or entry["Shard"]
                or check.commands != entry["Commands"]):
            raise ValueError("unit-shared-policy")
        key = (check.family, check.scope)
        if key in seen:
            raise ValueError("unit-shared-duplicate")
        seen.add(key)
        if check.family not in ALWAYS:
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
    if type(gate) is not Gate or type(policy) is not Policy:
        raise ValueError("unit-shared-policy")
    return execute(request, gate, runtime, policy.selected)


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
        slot, entry = resolve(request.manifest, row["slot"], request.digest)[0]
        if slot in shared:
            continue
        kind = routes[slot]
        if (kind not in output or kind == "browser" and entry["Platform"] != "web-linux"
                or kind == "portable" and entry["Platform"] != "linux-debian"
                or kind == "native" and entry["Platform"] == "web-linux"):
            raise ValueError("unit-routing-venue")
        output[kind]["include"].append(row)
    return output
