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
    if chosen == selection.parse():
        active = ["qualify (" + row["runner"] + ")" for row in rows(chosen)]
        skipped = ["Validate source scope", audit.SKIPPED_CORE_NAME,
                   "Validate synthetic scope",
                   "synthetic (${{ (matrix.machine || matrix.runner) }})"]
    else:
        active = ["synthetic (" + (row.get("machine") or row["runner"]) + ")"
                  for row in rows(chosen)] + ["Validate synthetic scope"]
        skipped = ["qualify", "Validate source scope", audit.SKIPPED_CORE_NAME]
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
        self.assertEqual(len(routes), 4)  # qualify, opt-in selection/job, concurrency
        for value in routes:
            self.assertEqual(set(json.loads(value)), spellings)
            self.assertEqual(len(json.loads(value)), len(spellings))
        self.assertIn("inputs.mode == 'synthetic' && contains(fromJSON(", text)
        self.assertEqual(text.count("inputs.mode == 'synthetic' && !contains(fromJSON("), 2)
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
