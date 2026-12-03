"""Clock rollback must not permit retained pre-fault evidence to restore admission."""

from dataclasses import replace
import unittest

from kit.ci.nightly import freeze, policy
from kit.ci.nightly.tests.factory import full, hour


class ReplayTests(unittest.TestCase):
    def test_review_probe_rejects_pre_fault_full_after_backward_observation(self):
        evidence, authority, recovery = full()
        obligation = policy.window(authority.now)
        state = freeze.observe(freeze.State(), evidence, authority, obligation, recovery)
        retained = replace(evidence, started_at=hour(4), completed_at=hour(5))
        later = replace(authority, now=hour(7))
        miss = freeze.selection_miss(state, hour(6))
        self.assertTrue(freeze.recover(miss, retained, later, obligation, recovery).frozen)
        skewed = freeze.observe(miss, None, replace(authority, now=hour(3)),
                                obligation, recovery)
        self.assertGreaterEqual(skewed.frozen_at, miss.frozen_at)
        self.assertGreater(skewed.fault_sequence, miss.fault_sequence)
        replayed = freeze.recover(skewed, retained, later, obligation, recovery)
        self.assertTrue(replayed.frozen)
        context = freeze.Admission("ordinary", later, obligation, True, evidence.needs)
        with self.assertRaises(ValueError):
            freeze.admit(replayed, evidence.units, context)

    def fault(self):
        evidence, authority, recovery = full()
        obligation = policy.window(authority.now)
        state = freeze.observe(freeze.State(), evidence, authority, obligation, recovery)
        return freeze.selection_miss(state, hour(6)), obligation

    def test_equal_or_older_timestamp_cannot_clear_current_fault_sequence(self):
        state, obligation = self.fault()
        for start in (hour(4), hour(6)):
            evidence, authority, recovery = full(fault_sequence=state.fault_sequence)
            evidence = replace(evidence, started_at=start, completed_at=hour(7))
            authority = replace(authority, now=hour(8))
            rejected = freeze.recover(state, evidence, authority, obligation, recovery)
            self.assertTrue(rejected.frozen)
            self.assertGreater(rejected.fault_sequence, state.fault_sequence)

    def test_post_fault_timestamps_do_not_replace_current_dispatch_sequence(self):
        state, obligation = self.fault()
        for sequence in (0, state.fault_sequence + 1):
            evidence, authority, recovery = full(fault_sequence=sequence)
            evidence = replace(evidence, started_at=hour(7), completed_at=hour(8))
            authority = replace(authority, now=hour(9))
            rejected = freeze.recover(state, evidence, authority, obligation, recovery)
            self.assertTrue(rejected.frozen)

    def test_regressed_recovery_clock_cannot_clear_even_current_sequence(self):
        state, obligation = self.fault()
        evidence, authority, recovery = full(fault_sequence=state.fault_sequence)
        evidence = replace(evidence, started_at=hour(7), completed_at=hour(8))
        authority = replace(authority, now=hour(5))
        rejected = freeze.recover(state, evidence, authority, obligation, recovery)
        self.assertTrue(rejected.frozen)
        self.assertEqual(rejected.reason, "nightly-clock-regression")
        self.assertEqual(rejected.frozen_at, hour(6))

    def test_new_bound_run_restores_without_resetting_sequence_or_clock(self):
        state, obligation = self.fault()
        evidence, authority, recovery = full(fault_sequence=state.fault_sequence)
        evidence = replace(evidence, started_at=hour(7), completed_at=hour(8))
        authority = replace(authority, now=hour(9))
        recovered = freeze.recover(state, evidence, authority, obligation, recovery)
        self.assertFalse(recovered.frozen)
        self.assertEqual(recovered.fault_sequence, state.fault_sequence)
        self.assertEqual(recovered.clock_high_water, hour(9))
        next_fault = freeze.selection_miss(recovered, hour(8))
        self.assertTrue(next_fault.frozen)
        self.assertEqual(next_fault.frozen_at, hour(9))
        self.assertGreater(next_fault.fault_sequence, recovered.fault_sequence)
        self.assertTrue(freeze.recover(next_fault, evidence, authority,
                                       obligation, recovery).frozen)

    def test_direct_freeze_and_reconcile_preserve_high_water_during_skew(self):
        state, obligation = self.fault()
        for operation in (lambda: freeze.freeze(state, "nightly-failed", hour(3)),
                          lambda: freeze.reconcile(state, obligation, hour(3))):
            rejected = operation()
            self.assertTrue(rejected.frozen)
            self.assertEqual(rejected.frozen_at, hour(6))
            self.assertEqual(rejected.clock_high_water, hour(6))
            self.assertEqual(rejected.reason, "nightly-clock-regression")

    def test_admission_refuses_regression_after_successful_clock_observation(self):
        evidence, authority, recovery = full()
        obligation = policy.window(authority.now)
        state = freeze.observe(freeze.State(), evidence, authority, obligation, recovery)
        state = freeze.reconcile(state, obligation, hour(6))
        context = freeze.Admission("ordinary", authority, obligation, True, evidence.needs)
        with self.assertRaisesRegex(ValueError, "clock-regression"):
            freeze.admit(state, evidence.units, context)
        with self.assertRaisesRegex(ValueError, "clock-regression"):
            freeze.admit(state, evidence, replace(context, reason="release"))

    def test_missing_or_mismatched_authenticated_dispatch_sequence_stays_frozen(self):
        state, obligation = self.fault()
        for sequence in (None, True, -1, "1", 2):
            evidence, authority, recovery = full(fault_sequence=state.fault_sequence)
            evidence = replace(evidence, started_at=hour(7), completed_at=hour(8),
                               fault_sequence=sequence)
            authority = replace(authority, now=hour(9))
            rejected = freeze.recover(state, evidence, authority, obligation, recovery)
            self.assertTrue(rejected.frozen)

    def test_successful_admission_returns_clock_high_water_for_persistence(self):
        evidence, authority, recovery = full()
        obligation = policy.window(authority.now)
        state = freeze.observe(freeze.State(), evidence, authority, obligation, recovery)
        later = replace(authority, now=hour(6))
        context = freeze.Admission("ordinary", later, obligation, True, evidence.needs)
        state = freeze.admit(state, evidence.units, context)
        self.assertEqual(state.clock_high_water, hour(6))
        regressed = replace(context, authority=replace(authority, now=hour(5)))
        with self.assertRaisesRegex(ValueError, "clock-regression"):
            freeze.admit(state, evidence.units, regressed)
        state = freeze.admit(state, evidence, replace(context, reason="release",
                                                     authority=replace(later, now=hour(7))))
        self.assertEqual(state.clock_high_water, hour(7))

    def test_old_unfrozen_state_without_clock_fence_does_not_admit_affected(self):
        evidence, authority, recovery = full()
        obligation = policy.window(authority.now)
        state = freeze.observe(freeze.State(), evidence, authority, obligation, recovery)
        state = replace(state, clock_high_water=None)
        rejected = freeze.reconcile(state, obligation, authority.now)
        self.assertTrue(rejected.frozen)
        self.assertGreater(rejected.fault_sequence, state.fault_sequence)
