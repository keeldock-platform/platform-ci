"""Qualification verdict needs every open L9 gate and a measured net benefit."""

import copy
import unittest

from kit.cache.seed import admission, qualify, timing


def evidence():
    good = dict(native_extraction=True, padding_bucket=admission.BUCKETS[0], peak_disk_mb=900,
                peak_memory_mb=500, cold_seconds=[300, 310, 305], warm_seconds=[200, 210, 205])
    return dict(
        service_modes=dict(none=dict(restore="denied", save="denied"),
                           read_only=dict(restore="allowed", save="denied"),
                           write_only=dict(restore="denied", save="allowed")),
        miss_vs_denied=dict(empty_miss=dict(outcome="success", matched_key=""),
                            denied=dict(outcome="failure")),
        publication=dict(success_published=True, failure_not_published=True),
        venues=dict(windows=good, **{"macos-intel": copy.deepcopy(good)}))


class QualifyTests(unittest.TestCase):
    def test_complete_evidence_proposes_both_pilots(self):
        result = qualify.judge(evidence())
        self.assertEqual(result["proposed_qualified_venues"], ["macos-intel", "windows"])
        self.assertEqual(result["venues"]["windows"]["saving_seconds"], 100)

    def test_each_missing_gate_blocks_everything(self):
        for name in ("service_modes", "miss_vs_denied", "publication"):
            value = evidence()
            del value[name]
            self.assertEqual(qualify.judge(value)["proposed_qualified_venues"], [])

    def test_no_net_benefit_or_too_few_runs_or_bounds_block_a_venue(self):
        for change in (dict(warm_seconds=[300, 305, 310]), dict(warm_seconds=[1, 2]),
                       dict(peak_disk_mb=99999), dict(padding_bucket=7),
                       dict(native_extraction=False)):
            value = evidence()
            value["venues"]["windows"].update(change)
            result = qualify.judge(value)
            self.assertNotIn("windows", result["proposed_qualified_venues"])
            self.assertNotIn("macos-intel", result["proposed_qualified_venues"])

    def test_other_venues_need_both_pilots(self):
        value = evidence()
        value["venues"]["fedora"] = copy_of(value["venues"]["windows"])
        self.assertEqual(qualify.judge(value)["proposed_qualified_venues"],
                         ["fedora", "macos-intel", "windows"])
        value["venues"]["macos-intel"]["peak_disk_mb"] = 99999
        self.assertEqual(qualify.judge(value)["proposed_qualified_venues"], ["windows"])

    def test_timing_reduces_jobs_to_slot_seconds_and_marks_restore(self):
        listing = dict(jobs=[
            dict(name="unit-win-1", conclusion="success", started_at="2026-12-04T10:00:00Z",
                 completed_at="2026-12-04T10:05:00Z", steps=[dict(
                     name=timing.RESTORE_STEP, conclusion="success",
                     started_at="2026-12-04T10:01:00Z", completed_at="2026-12-04T10:01:20Z")]),
            dict(name="unit-mac-1", conclusion="success", started_at="2026-12-04T10:00:00Z",
                 completed_at="2026-12-04T10:06:00Z", steps=[]),
            dict(name="plan", conclusion="success")])
        slots = timing.reduce(listing)
        self.assertEqual(slots["win-1"], dict(job_seconds=300, restore_ran=True,
                                              restore_seconds=20))
        self.assertFalse(slots["mac-1"]["restore_ran"])
        self.assertNotIn("plan", slots)


def copy_of(value):
    return copy.deepcopy(value)
