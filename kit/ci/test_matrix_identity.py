"""Workflow matrix spellings and auditor identities agree for combined machine selections."""

import itertools
import json
from pathlib import Path
import re
import unittest

from diagnostic import audit, selection
from machines import catalog

WORKFLOW = Path(__file__).resolve().parents[2] / ".github/workflows/core-three-platform.yml"


def rows(chosen):
    matrix = selection.matrix(chosen)
    return matrix.get("include", [{"runner": value} for value in matrix.get("runner", [])])


def synthetic_jobs(chosen):
    source_literals = ["DIAGNOSTIC core (" + value + ")" for value in catalog.CONTAINERS]
    literal_jobs = {"synthetic (" + value + ")" for value in catalog.CONTAINERS}
    if chosen == selection.parse():
        active = ["qualify (" + row["runner"] + ")" for row in rows(chosen)]
        skipped = ["Validate source scope", audit.SKIPPED_CORE_NAME,
                   "Validate synthetic scope", audit.SKIPPED_SYNTHETIC_NAME]
    else:
        matrix = catalog.native_matrix(chosen["platforms"])
        native_rows = matrix.get("include", [{"runner": value} for value in matrix.get("runner", [])])
        active = (["synthetic (" + (row.get("machine") or row["runner"]) + ")"
                   for row in native_rows] if catalog.has_native(chosen["platforms"]) else [])
        active += ["synthetic (" + value + ")" for value in chosen["platforms"]
                   if value in catalog.CONTAINERS] + ["Validate synthetic scope"]
        skipped = ["qualify", "Validate source scope", audit.SKIPPED_CORE_NAME]
        if not catalog.has_native(chosen["platforms"]):
            skipped += [audit.SKIPPED_SYNTHETIC_NAME]
    skipped += source_literals + sorted(literal_jobs - set(active))
    return ([dict(name=name, conclusion="success") for name in active]
            + [dict(name=name, conclusion="skipped", runner_id=0, steps=[]) for name in skipped])


class MatrixIdentityTests(unittest.TestCase):
    def test_every_mixed_default_and_extra_subset_in_both_orders(self):
        machines = list(catalog.DEFAULTS | catalog.EXTRA)
        checked = 0
        for size in range(2, len(machines) + 1):
            for group in itertools.combinations(machines, size):
                if not (set(group) & catalog.DEFAULTS.keys() and set(group) & catalog.EXTRA.keys()):
                    continue
                canonical = selection.parse(",".join(group))
                for spelling in (group, group[::-1], group[1:] + group[:1]):
                    chosen = selection.parse(",".join(spelling))
                    self.assertEqual(chosen, canonical)
                    self.assertEqual(chosen["scope"], "diagnostic")
                    actual_source = {"DIAGNOSTIC core (" + (row.get("machine") or row["runner"])
                                     + ")" for row in rows(chosen)}
                    self.assertEqual(audit.source_job_names(chosen), actual_source)
                    audit.require_synthetic_job_inventory(synthetic_jobs(chosen), chosen)
                checked += 1
        self.assertEqual(checked,
                         (2 ** len(catalog.DEFAULTS) - 1) * (2 ** len(catalog.EXTRA) - 1))

    def test_explicit_complete_lists_share_default_route_and_scope(self):
        text = WORKFLOW.read_text()
        routes = re.findall(r"contains\(fromJSON\('([^']+)'\), inputs.platforms\)", text)
        spellings = {"all", *(",".join(order) for order in itertools.permutations(catalog.DEFAULTS))}
        self.assertEqual(len(routes), 3)  # qualify, opt-in selection, concurrency
        for value in routes:
            self.assertEqual(set(json.loads(value)), spellings)
            self.assertEqual(len(json.loads(value)), len(spellings))
        self.assertIn("inputs.mode == 'synthetic' && contains(fromJSON(", text)
        self.assertEqual(text.count("inputs.mode == 'synthetic' && !contains(fromJSON("), 1)
        for spelling in spellings:
            chosen = selection.parse(spelling)
            self.assertEqual(chosen, selection.parse())
            audit.require_synthetic_job_inventory(synthetic_jobs(chosen), chosen)
            self.assertEqual(audit.source_job_names(chosen),
                             audit.source_job_names(selection.parse()))
            targeted = selection.parse(spelling, "t01")
            self.assertEqual(targeted["scope"], "diagnostic")
            with self.assertRaises(ValueError):
                audit.require_full_manifest({"binding": dict(targeted, mode="source")})

    def test_literal_job_inventory_refuses_missing_or_executed_skipped_source_jobs(self):
        for platforms in ("all", "arch", "linux,arch", "android"):
            chosen = selection.parse(platforms)
            jobs = synthetic_jobs(chosen)
            source_name = "DIAGNOSTIC core (fedora)"
            with self.assertRaises(ValueError):
                audit.require_synthetic_job_inventory(
                    [job for job in jobs if job["name"] != source_name], chosen)
            with self.assertRaises(ValueError):
                audit.require_synthetic_job_inventory([
                    dict(job, conclusion="success") if job["name"] == source_name else job
                    for job in jobs], chosen)

    def test_duplicate_machines_and_duplicate_or_active_jobs_refuse(self):
        for machine in catalog.DEFAULTS | catalog.EXTRA:
            for spelling in (machine + "," + machine, "linux,ios," + machine + "," + machine):
                with self.assertRaises(ValueError):
                    selection.parse(spelling)
        chosen = selection.parse("linux,ios")
        jobs = synthetic_jobs(chosen)
        for invalid in (jobs + [jobs[0]], jobs[1:], jobs + [dict(name="unexpected")],
                        [dict(job, conclusion="success") if job["name"] == "qualify" else job
                         for job in jobs]):
            with self.assertRaises(ValueError):
                audit.require_synthetic_job_inventory(invalid, chosen)


if __name__ == "__main__":
    unittest.main()
