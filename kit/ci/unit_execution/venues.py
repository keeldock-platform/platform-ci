"""Deterministic full-run venue expansion; canonical planning still belongs to ci-kit."""

import copy

from kit.ci.unit_results.manifest import build, validate
from kit.ci.machines.catalog import FULL
DIRECT = {"linux-arch": "arch", "windows-x64": "windows", "windows-arm64": "windows-arm",
          "macos-arm64": "macos", "macos-x64": "macos-intel", "ios-simulator": "ios",
          "android-emulator": "android", "web-linux": "linux", "server-linux-x64": "linux",
          "server-linux-arm64": "linux-arm"}
NATIVE = frozenset(("windows-x64", "windows-arm64", "macos-arm64", "macos-x64"))


def expand(manifest):
    """Map applicable Linux-native checks onto retained distro/architecture obligations.

    Commands and dependency selection are unchanged canonical planner output. Each venue receives
    a distinct private work slot, including distro/architecture readback in its sealed receipt.
    A Linux-only portable unit remains Linux-only. Mobile entries must exist explicitly.
    """
    data = validate(manifest, manifest.data()["identity"])
    plan = copy.deepcopy(data["plan"])
    original = plan["Selected"]
    units = {}
    checks = set()
    for entry in original:
        if "Venue" in entry:
            raise ValueError("unit-venue-reuse")
        units.setdefault(entry["Unit"], set()).add(entry["Platform"])
        checks.add((entry["Unit"], entry["Check"], entry["Variant"], entry["Shard"],
                    entry["Platform"]))
    expanded = []
    for entry in original:
        platform = entry["Platform"]
        if platform == "linux-debian":
            venues = ["linux"]
            if (units[entry["Unit"]] & NATIVE
                    and entry.get("Execution", "native") == "native"):
                venues += ["linux-arm", "fedora", "debian", "opensuse"]
                key = tuple(entry[name] for name in ("Unit", "Check", "Variant", "Shard"))
                if (*key, "linux-arch") not in checks:
                    venues.append("arch")
        elif platform in DIRECT:
            venues = [DIRECT[platform]]
        else:
            raise ValueError("unit-venue-platform")
        for venue in venues:
            expanded.append(dict(entry, Venue=venue))
    plan["Selected"] = expanded
    plan["Packs"] = []
    for platform, venue in sorted({(e["Platform"], e["Venue"]) for e in expanded}):
        plan["Packs"].append(dict(Platform=platform, Venue=venue, Units=[
            entry for entry in expanded
            if (entry["Platform"], entry["Venue"]) == (platform, venue)]))
    if {entry["Venue"] for entry in expanded} != set(FULL):
        raise ValueError("unit-full-venue-completeness")
    return build(plan, data["identity"], data["classification"])
