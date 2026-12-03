"""Exact full census, canonical results, venue and image refusal cases."""

import copy
from dataclasses import replace
import unittest

from kit.ci.nightly.coverage import verify
from kit.ci.unit_results import manifest as manifests

from kit.ci.nightly.tests.factory import full, hour


class CoverageTests(unittest.TestCase):
    def test_complete_full_coverage_passes(self):
        evidence, authority, _ = full()
        verify(evidence, authority)

    def test_each_missing_or_failed_native_venue_refuses(self):
        for venue in full()[0].native["venues"]:
            for outcome in (None, "failure", "skipped", "cancelled", "timed_out"):
                with self.subTest(venue=venue, outcome=outcome):
                    evidence, authority, _ = full()
                    if outcome is None:
                        del evidence.native["venues"][venue]
                    else:
                        evidence.native["venues"][venue]["result"] = outcome
                    with self.assertRaises(ValueError):
                        verify(evidence, authority)

    def test_unknown_or_changed_images_refuse(self):
        for image in (None, "", "unknown", "b" * 64):
            with self.subTest(image=image):
                evidence, authority, _ = full()
                evidence.native["venues"]["linux"]["image_sha256"] = image
                with self.assertRaises(ValueError):
                    verify(evidence, authority)

    def test_native_rollup_and_identity_are_required(self):
        evidence, authority, _ = full()
        evidence.native["needs"]["core-macos"]["result"] = "skipped"
        with self.assertRaises(ValueError):
            verify(evidence, authority)
        evidence, authority, _ = full()
        evidence.native["identity"] = dict(authority.identity, run_id="999")
        with self.assertRaises(ValueError):
            verify(evidence, authority)

    def test_full_flag_cannot_hide_omitted_unit(self):
        evidence, authority, _ = full()
        data = evidence.units.manifest.data()
        data["plan"]["Selected"].pop()
        data["plan"]["FullFallback"] = True
        narrow = manifests.build(data["plan"], data["identity"], data["classification"])
        evidence = replace(evidence, units=replace(evidence.units, manifest=narrow,
                                                   expected_sha256=narrow.sha256))
        with self.assertRaisesRegex(ValueError, "full-census"):
            verify(evidence, authority)

    def test_required_variant_missing_or_result_stale_refuses(self):
        for mutation in ("missing", "failure", "stale", "zero"):
            with self.subTest(mutation=mutation):
                evidence, authority, _ = full()
                if mutation == "missing":
                    evidence.units.results.pop()
                elif mutation == "zero":
                    evidence.units.results.clear()
                elif mutation == "failure":
                    evidence.units.results[0]["state"] = "failed"
                else:
                    record = copy.deepcopy(evidence.units.results[0])
                    record["identity"]["attempt"] += 1
                    evidence.units.results[0] = record
                with self.assertRaises(ValueError):
                    verify(evidence, authority)

    def test_census_binding_and_time_are_independent_authority(self):
        evidence, authority, _ = full()
        bad_authorities = (replace(authority, census_sha256="b" * 64),
                           replace(authority, not_before=hour(2)),
                           replace(authority, now=hour(1)),
                           replace(authority, images={}))
        for bad in bad_authorities:
            with self.subTest(authority=bad):
                with self.assertRaises(ValueError):
                    verify(evidence, bad)
