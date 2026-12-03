"""Nightly obligation, latched failures, recovery and current candidate admission."""

from dataclasses import replace
from datetime import timedelta
import unittest

from kit.ci.nightly import freeze, policy
from kit.ci.unit_results import manifest as manifests
from kit.ci.unit_results.tests import factory as units

from kit.ci.nightly.tests.factory import full, hour


class FreezeTests(unittest.TestCase):
    def ready(self):
        evidence, authority, recovery = full()
        obligation = policy.window(authority.now)
        state = freeze.observe(freeze.State(), evidence, authority, obligation, recovery)
        self.assertFalse(state.frozen)
        context = freeze.Admission("ordinary", authority, obligation, True, evidence.needs)
        return state, evidence, context, recovery

    def test_initial_or_absent_state_denies_affected(self):
        _, evidence, context, _ = self.ready()
        for state in (None, freeze.State()):
            with self.subTest(state=state):
                with self.assertRaises(ValueError):
                    freeze.admit(state, evidence.units, context)

    def test_cutover_is_explicit_and_current_candidate_still_required(self):
        state, evidence, context, _ = self.ready()
        freeze.admit(state, evidence.units, context)
        with self.assertRaises(ValueError):
            freeze.admit(state, evidence.units, replace(context, cutover_qualified=False))
        new_identity = dict(context.authority.identity, source_sha="f" * 40)
        context = replace(context, authority=replace(context.authority, identity=new_identity))
        with self.assertRaisesRegex(ValueError, "candidate-binding"):
            freeze.admit(state, evidence.units, context)
        data = evidence.units.manifest.data()
        fresh = manifests.build(data["plan"], new_identity, data["classification"])
        candidate = replace(evidence.units, manifest=fresh, results=units.results(fresh),
                            identity=new_identity, expected_sha256=fresh.sha256)
        freeze.admit(state, candidate, context)

    def test_next_night_due_then_missing_freezes(self):
        state, evidence, context, _ = self.ready()
        tomorrow = hour(3) + timedelta(days=1)
        obligation = policy.window(tomorrow)
        self.assertFalse(freeze.reconcile(state, obligation, tomorrow).frozen)
        late = tomorrow.replace(hour=8)
        authority = replace(context.authority, now=late)
        context = replace(context, obligation=obligation, authority=authority)
        state = freeze.reconcile(state, obligation, late)
        self.assertTrue(state.frozen)
        self.assertEqual(state.reason, "nightly-missing")
        with self.assertRaises(ValueError):
            freeze.admit(state, evidence.units, context)

    def test_old_or_future_obligation_cannot_hide_a_missed_night(self):
        state, _, context, _ = self.ready()
        regressed = freeze.reconcile(state, context.obligation, hour(3) - timedelta(days=1))
        self.assertTrue(regressed.frozen)
        self.assertEqual(regressed.reason, "nightly-clock-regression")
        with self.assertRaises(ValueError):
            freeze.reconcile(state, context.obligation, hour(3) + timedelta(days=1))

    def test_skipped_nights_freeze_even_before_todays_deadline(self):
        state, _, _, _ = self.ready()
        later = hour(3) + timedelta(days=2)
        state = freeze.reconcile(state, policy.window(later), later)
        self.assertTrue(state.frozen)
        self.assertEqual(state.reason, "nightly-missing")

    def test_future_or_non_midnight_coverage_state_freezes(self):
        state, _, context, _ = self.ready()
        for due in (hour(1), hour(0) + timedelta(days=1)):
            with self.subTest(due=due):
                invalid = replace(state, covered_due=due)
                invalid = freeze.reconcile(invalid, context.obligation, context.authority.now)
                self.assertTrue(invalid.frozen)

    def test_late_failed_missing_and_unknown_image_freeze(self):
        for mutation in ("late", "failure", "missing", "image"):
            with self.subTest(mutation=mutation):
                state, evidence, context, recovery = self.ready()
                authority = context.authority
                if mutation == "late":
                    evidence = replace(evidence, completed_at=hour(9))
                    authority = replace(authority, now=hour(10))
                elif mutation == "failure":
                    evidence.units.results[0]["state"] = "failed"
                elif mutation == "missing":
                    evidence = None
                else:
                    evidence.native["venues"]["linux"]["image_sha256"] = "unknown"
                state = freeze.observe(state, evidence, authority, context.obligation, recovery)
                self.assertTrue(state.frozen)
                with self.assertRaises(ValueError):
                    freeze.admit(state, full()[0].units, context)

    def test_omitted_failure_latches_until_fresh_full_requalification(self):
        state, evidence, context, recovery = self.ready()
        state = freeze.selection_miss(state, hour(3))
        with self.assertRaises(ValueError):
            freeze.admit(state, evidence.units, context)
        old = freeze.recover(state, evidence, context.authority, context.obligation, recovery)
        self.assertTrue(old.frozen)
        identity = dict(context.authority.identity, run_id="999")
        identity["url"] = "https://github.com/" + identity["ci_repo"] + "/actions/runs/999"
        fresh, authority, _ = full(identity, state.fault_sequence)
        fresh = replace(fresh, started_at=hour(4), completed_at=hour(5))
        authority = replace(authority, now=hour(6))
        for bad in (None, replace(recovery, classified=False), replace(recovery, fixed=False),
                    replace(recovery, qualified_selector_sha256="b" * 64)):
            with self.subTest(recovery=bad):
                rejected = freeze.recover(state, fresh, authority, context.obligation, bad)
                self.assertTrue(rejected.frozen)
        recovered = freeze.recover(state, fresh, authority, context.obligation, recovery)
        self.assertFalse(recovered.frozen)

    def test_fresh_full_can_recover_after_missed_deadline(self):
        state, evidence, context, recovery = self.ready()
        state = freeze.freeze(state, "nightly-missing", hour(9))
        evidence, authority, _ = full(fault_sequence=state.fault_sequence)
        evidence = replace(evidence, started_at=hour(10), completed_at=hour(11))
        authority = replace(authority, now=hour(12))
        state = freeze.recover(state, evidence, authority, context.obligation, recovery)
        self.assertFalse(state.frozen)

    def test_requalified_new_selector_can_restore_affected_admission(self):
        state, _, context, _ = self.ready()
        state = freeze.selection_miss(state, hour(3))
        identity = dict(context.authority.identity, selector_sha256="b" * 64)
        evidence, authority, recovery = full(identity, state.fault_sequence)
        evidence = replace(evidence, started_at=hour(4), completed_at=hour(5))
        authority = replace(authority, now=hour(6))
        state = freeze.recover(state, evidence, authority, context.obligation, recovery)
        self.assertFalse(state.frozen)
        context = replace(context, authority=authority, needs=evidence.needs)
        freeze.admit(state, evidence.units, context)

    def test_selector_control_kit_or_image_drift_denies_affected(self):
        state, evidence, context, _ = self.ready()
        for key in ("selector_sha256", "control_sha", "kit_sha", "ci_repo"):
            identity = dict(context.authority.identity)
            identity[key] = "b" * (64 if key == "selector_sha256" else 40)
            if key == "ci_repo":
                identity[key] = "sample/other"
                identity["url"] = ("https://github.com/sample/other/actions/runs/"
                                   + identity["run_id"])
            authority = replace(context.authority, identity=identity)
            with self.assertRaises(ValueError):
                freeze.admit(state, evidence.units, replace(context, authority=authority))
        images = dict(context.authority.images, linux="b" * 64)
        authority = replace(context.authority, images=images)
        with self.assertRaises(ValueError):
            freeze.admit(state, evidence.units, replace(context, authority=authority))

    def test_release_global_nightly_unknown_require_current_fresh_full(self):
        state, evidence, context, _ = self.ready()
        for reason in ("release", "nightly", "global", "unknown"):
            with self.subTest(reason=reason):
                current = replace(context, reason=reason)
                freeze.admit(freeze.State(), evidence, current)
                with self.assertRaises(ValueError):
                    freeze.admit(state, evidence.units, current)
                stale = replace(current.authority, not_before=hour(3))
                with self.assertRaises(ValueError):
                    freeze.admit(state, evidence, replace(current, authority=stale))
