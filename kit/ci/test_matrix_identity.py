"""Workflow matrix spellings and auditor identities agree for combined machine selections."""

import itertools
from pathlib import Path
import unittest

from diagnostic import audit, selection
from machines import catalog

WORKFLOW = Path(__file__).resolve().parents[2] / ".github/workflows/core-three-platform.yml"


def rows(chosen):
    return selection.matrix(chosen)["include"]


def synthetic_jobs(chosen):
    """Provider job listing a synthetic run of this selection must produce."""
    platforms = chosen["platforms"]
    active = ["Validate synthetic scope"] + [
        "synthetic (" + (row.get("machine") or row["runner"]) + ")" for row in rows(chosen)]
    skipped = ["Validate source scope", "admission (all machines)", audit.SKIPPED_CORE_NAME,
               audit.SKIPPED_CORE_MACOS_NAME]
    skipped += [audit.skipped_literal_source(value) for value in catalog.CONTAINERS]
    skipped += ["synthetic (" + value + ")" for value in catalog.CONTAINERS
                if value not in platforms]
    if not catalog.has_native(platforms):
        skipped.append(audit.SKIPPED_SYNTHETIC_NAME)
    if not catalog.has_macos(platforms):
        skipped.append(audit.SKIPPED_SYNTHETIC_MACOS_NAME)
    return ([dict(name=name, conclusion="success") for name in active]
            + [dict(name=name, conclusion="skipped", runner_id=0, steps=[]) for name in skipped])


class MatrixIdentityTests(unittest.TestCase):
    def test_every_subset_in_three_orders_has_matching_identities(self):
        machines = list(catalog.FULL)
        checked = 0
        for size in range(1, len(machines) + 1):
            for group in itertools.combinations(machines, size):
                canonical = selection.parse(",".join(group))
                for spelling in (group, group[::-1], group[1:] + group[:1]):
                    chosen = selection.parse(",".join(spelling))
                    self.assertEqual(chosen, canonical)
                    self.assertEqual(chosen["scope"], "full" if size == len(machines)
                                     else "diagnostic")
                    actual_source = {"DIAGNOSTIC core (" + (row.get("machine") or row["runner"])
                                     + ")" for row in rows(chosen)}
                    if size < len(machines):
                        self.assertEqual(audit.source_job_names(chosen), actual_source)
                    audit.require_synthetic_job_inventory(synthetic_jobs(chosen), chosen)
                checked += 1
        self.assertEqual(checked, 2 ** len(machines) - 1)

    def test_default_all_and_complete_lists_are_the_only_admitting_selections(self):
        full = selection.parse()
        self.assertEqual(selection.parse("all"), full)
        self.assertEqual(selection.parse(",".join(catalog.FULL)), full)
        self.assertEqual(full["scope"], "full")
        self.assertEqual(audit.source_job_names(full),
                         {"core (" + (row.get("machine") or row["runner"]) + ")"
                          for row in rows(full)})
        for spelling in ("linux,windows,macos", "windows,macos,linux", "macos,linux,windows"):
            chosen = selection.parse(spelling)
            self.assertEqual(chosen["scope"], "diagnostic")
            self.assertEqual(audit.source_job_names(chosen),
                             {"DIAGNOSTIC core (ubuntu-24.04)", "DIAGNOSTIC core (windows-2025)",
                              "DIAGNOSTIC core (macos-15)"})
        for spelling in ("all", ",".join(catalog.FULL)):
            targeted = selection.parse(spelling, "t01")
            self.assertEqual(targeted["scope"], "diagnostic")
            with self.assertRaises(ValueError):
                audit.require_full_manifest({"binding": dict(targeted, mode="source")})

    def test_workflow_has_one_synthetic_path_and_never_cancels_or_serialises_runs(self):
        text = WORKFLOW.read_text()
        self.assertNotIn("inputs.platforms", text)  # selection is only via the validated job
        self.assertIn("cancel-in-progress: false", text)
        self.assertNotIn("cancel-in-progress: true", text)
        self.assertIn("group: three-platform-${{ github.run_id }}-${{ github.run_attempt }}", text)
        self.assertNotIn("\n  qualify:", text)
        for job in ("synthetic-selection", "synthetic-qualify", "synthetic-macos"):
            self.assertIn("\n  " + job + ":", text)
        self.assertIn("if: ${{ github.event_name != 'workflow_dispatch' || inputs.mode == "
                      "'synthetic' }}", text)

    def test_literal_job_inventory_refuses_missing_or_executed_skipped_source_jobs(self):
        for platforms in ("all", "arch", "linux,arch", "android", "linux,windows,macos"):
            chosen = selection.parse(platforms)
            jobs = synthetic_jobs(chosen)
            source_name = audit.skipped_literal_source("fedora")
            with self.assertRaises(ValueError):
                audit.require_synthetic_job_inventory(
                    [job for job in jobs if job["name"] != source_name], chosen)
            with self.assertRaises(ValueError):
                audit.require_synthetic_job_inventory([
                    dict(job, conclusion="success") if job["name"] == source_name else job
                    for job in jobs], chosen)

    def test_duplicate_machines_and_duplicate_or_active_jobs_refuse(self):
        for machine in catalog.FULL:
            for spelling in (machine + "," + machine, "linux,ios," + machine + "," + machine):
                with self.assertRaises(ValueError):
                    selection.parse(spelling)
        chosen = selection.parse("linux,ios")
        jobs = synthetic_jobs(chosen)
        for invalid in (jobs + [jobs[0]], jobs[1:], jobs + [dict(name="unexpected")],
                        [dict(job, conclusion="success") if job["name"] == "Validate source scope"
                         else job for job in jobs]):
            with self.assertRaises(ValueError):
                audit.require_synthetic_job_inventory(invalid, chosen)


if __name__ == "__main__":
    unittest.main()
