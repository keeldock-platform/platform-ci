"""Synthetic authenticated coordinator readbacks; no workflow or command execution."""

from datetime import datetime, timezone

from kit.ci.diagnostic.admission import FLAGS, GROUPS
from kit.ci.machines.catalog import FULL
from kit.ci.nightly.coverage import FullAuthority, FullCoverage
from kit.ci.nightly.freeze import Recovery
from kit.ci.unit_results.admission import Evidence
from kit.ci.unit_results.manifest import build
from kit.ci.unit_results.tests import factory as units


def hour(value):
    return datetime(2026, 1, 2, value, tzinfo=timezone.utc)


def full(identity=None, fault_sequence=0):
    identity = dict(identity or units.identity())
    if fault_sequence:
        identity["run_id"] = str(int(identity["run_id"]) + fault_sequence)
        identity["url"] = (f'https://github.com/{identity["ci_repo"]}/actions/runs/'
                           + identity["run_id"])
    manifest = build(units.plan(2), identity, units.classification())
    identity = manifest.data()["identity"]
    images = {venue: "a" * 64 for venue in FULL}
    selection = {"full": "true", "targeted": "false", "label": "core"}
    selection.update({flag: "true" for flag in FLAGS})
    needs = {group: {"result": "success"} for group in GROUPS}
    needs["source-selection"] = {"result": "success", "outputs": selection}
    native = {"identity": identity, "needs": needs, "venues": {
        venue: {"result": "success", "image_sha256": images[venue]} for venue in FULL}}
    evidence = Evidence(manifest, units.results(manifest), identity, manifest.sha256)
    coverage = FullCoverage(evidence, units.needs(manifest), manifest, native,
                            hour(1), hour(2), fault_sequence)
    authority = FullAuthority(identity, manifest.sha256, images, hour(0), hour(3), fault_sequence)
    recovery = Recovery(True, True, identity["selector_sha256"])
    return coverage, authority, recovery
