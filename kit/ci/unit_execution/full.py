"""Full-campaign composition from the canonical catalogue, before any affected cutover."""

import copy

from kit.ci.unit_results import manifest, matrix
from . import venues

BATCH_SIZE = 256
EXECUTIONS = frozenset(("shared", "portable", "native", "browser"))


def _family(entry, unit, shared):
    check = unit["checks"][entry["Check"]]
    platforms = set(check["platforms"])
    if entry["Unit"] in shared:
        if platforms != {"linux-debian"} or entry["Variant"] or entry["Shard"]:
            raise ValueError("unit-full-shared-venue")
        return "shared"
    if entry["Check"] in ("format", "lint", "types") and platforms in (
            {"linux-debian"}, {"web-linux"}):
        return "shared"
    if entry["Platform"] == "web-linux":
        return "browser"
    if set(unit["platforms"]) == {"linux-debian"} and entry["Check"] == "unit":
        return "portable"
    return "native"


def compile(snapshot, identity, classification):
    """Consume private output of unit-control plan, never a descriptor-provided authority flag.

    All canonical root shared units run once, preserving their commands and assertions. Existing
    affected Policy's stricter scoped recipes remain separate and unqualified. No private ID map
    or parallel schema/catalogue/graph is introduced by this full-only composition.
    """
    if type(snapshot) is not dict or set(snapshot) != {"plan", "catalogue", "origins", "shared"}:
        raise ValueError("unit-full-snapshot")
    units = {}
    for unit in snapshot["catalogue"]:
        if unit["id"] in units:
            raise ValueError("unit-full-catalogue")
        units[unit["id"]] = unit
    shared = {unit["id"] for definition in snapshot["shared"].values()
              for unit in definition["units"]}
    if not shared or not shared <= set(units):
        raise ValueError("unit-full-shared-census")
    plan = copy.deepcopy(snapshot["plan"])
    present = set()
    for entry in plan["Selected"]:
        unit = units.get(entry["Unit"])
        if unit is None or entry["Check"] not in unit["checks"]:
            raise ValueError("unit-full-catalogue")
        entry["Execution"] = _family(entry, unit, shared)
        entry["BudgetSeconds"] = unit["timeout_seconds"]
        if entry["Execution"] == "shared":
            present.add(entry["Unit"])
    if not shared <= present:
        raise ValueError("unit-full-shared-census")
    plan["Campaign"] = "full"
    plan["Packing"] = {"version": 1, "budget": "existing-source-timeouts-80pct"}
    if type(classification) is not dict or classification.get("kind") != "work":
        raise ValueError("unit-full-classification")
    expected = manifest.build(plan, identity, classification)
    expected = venues.expand(expected)
    matrix.matrix(expected, BATCH_SIZE, max_rows=248)
    return expected


def partitions(expected):
    data = manifest.validate(expected, expected.data()["identity"], expected.sha256)
    if data["plan"].get("Campaign") != "full":
        raise ValueError("unit-full-scope")
    output = {family: {"include": []} for family in EXECUTIONS}
    for row in matrix.matrix(expected, BATCH_SIZE, max_rows=248)["include"]:
        if row.get("execution") not in EXECUTIONS:
            raise ValueError("unit-full-routing")
        output[row["execution"]]["include"].append(row)
    if not output["shared"]["include"]:
        raise ValueError("unit-full-shared-census")
    return output
