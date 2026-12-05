"""Fail-closed transitions embedded in existing trusted coordinator state; no I/O or dispatch."""

from dataclasses import dataclass, replace
from datetime import timedelta

from kit.ci.unit_results.admission import verify as verify_units
from kit.ci.unit_results.manifest import validate_identity

from .coverage import FullAuthority, verify as verify_full
from .policy import Window, current, digest, fingerprint, scope, utc


@dataclass(frozen=True, repr=False)
class State:
    """Coordinator-owned private state; absence and initial state both deny affected admission."""

    frozen: bool = True
    reason: str = "nightly-unavailable"
    frozen_at: object = None
    covered_due: object = None
    selector_sha256: str = ""
    policy_sha256: str = ""
    fault_sequence: int = 0
    clock_high_water: object = None


@dataclass(frozen=True, repr=False)
class Recovery:
    """Coordinator's independent classification and ten-wave selector qualification readback."""

    classified: bool
    fixed: bool
    qualified_selector_sha256: str


def freeze(state, reason, now):
    """Persist this returned value before evaluating another affected candidate."""
    now = utc(now)
    if type(state) is not State:
        state = State()
    if type(state.fault_sequence) is not int or state.fault_sequence < 0:
        raise ValueError("nightly-fault-sequence")
    if _clock_regressed(state, now):
        reason = "nightly-clock-regression"
    clocks = [utc(value) for value in (now, state.frozen_at, state.clock_high_water)
              if value is not None]
    fence = max(clocks)
    return replace(state, frozen=True, reason=reason, frozen_at=fence,
                   fault_sequence=state.fault_sequence + 1, clock_high_water=fence)


def _clock_regressed(state, now):
    if type(state) is not State:
        return False
    return any(utc(now) < utc(value) for value in (state.clock_high_water, state.frozen_at)
               if value is not None)


def reconcile(state, obligation, now):
    """A missing deadline freezes; a previous day's green cannot satisfy a new obligation."""
    now = utc(now)
    if _clock_regressed(state, now):
        return freeze(state, "nightly-clock-regression", now)
    current(obligation, now)
    if type(state) is not State:
        return freeze(State(), "nightly-unavailable", now)
    if state.frozen is False and state.clock_high_water is None:
        return freeze(state, "nightly-state-invalid", now)
    if state.covered_due is not None:
        covered = utc(state.covered_due)
        midnight = covered.replace(hour=0, minute=0, second=0, microsecond=0)
        if covered > obligation.due or covered != midnight:
            return freeze(state, "nightly-state-invalid", now)
        if covered < obligation.due - timedelta(days=1):
            return freeze(state, "nightly-missing", now)
    if now >= utc(obligation.deadline) and state.covered_due != obligation.due:
        return freeze(state, "nightly-missing", now)
    return replace(state, clock_high_water=now)


def observe(state, evidence, authority, obligation, recovery):
    """Record nightly success or freeze on any missing/failed/stale/late/incomplete evidence."""
    if type(authority) is not FullAuthority or type(obligation) is not Window:
        raise ValueError("nightly-authority")
    state = reconcile(state, obligation, authority.now)
    if _clock_regressed(state, authority.now):
        return state
    try:
        verify_full(evidence, replace(authority, not_before=obligation.due))
        if utc(evidence.completed_at) > utc(obligation.deadline):
            raise ValueError("nightly-late")
    except (ValueError, TypeError, AttributeError):
        return freeze(state, "nightly-failed", authority.now)
    return recover(state, evidence, authority, obligation, recovery)


def recover(state, evidence, authority, obligation, recovery):
    """A fresh full recovery may close a missed night after its completion deadline."""
    if _clock_regressed(state, authority.now):
        return freeze(state, "nightly-clock-regression", authority.now)
    current(obligation, authority.now)
    if type(state) is not State:
        state = State()
    try:
        verify_full(evidence, replace(authority, not_before=obligation.due))
        if not _recovered(state, evidence, authority, recovery):
            raise ValueError("nightly-requalification-required")
    except (ValueError, TypeError, AttributeError):
        return freeze(state, "nightly-requalification-required", authority.now)
    selector = authority.identity["selector_sha256"]
    return replace(state, frozen=False, reason="covered", frozen_at=None,
                   covered_due=obligation.due, selector_sha256=selector,
                   policy_sha256=fingerprint(authority), clock_high_water=utc(authority.now))


def _recovered(state, evidence, authority, recovery):
    if type(recovery) is not Recovery:
        return False
    if (type(state.fault_sequence) is not int or state.fault_sequence < 0
            or authority.fault_sequence != state.fault_sequence):
        return False
    digest(recovery.qualified_selector_sha256)
    if (recovery.classified is not True or recovery.fixed is not True
            or recovery.qualified_selector_sha256 != authority.identity["selector_sha256"]):
        return False
    if state.frozen_at is not None and utc(evidence.started_at) <= utc(state.frozen_at):
        return False
    return True


def selection_miss(state, now):
    """Trusted private prediction comparator reports an unexplained omitted failure."""
    return freeze(state, "unexplained-selection-miss", now)


def admit(state, candidate, context):
    """Verify current evidence and return clock state for atomic coordinator persistence."""
    if type(context) is not Admission:
        raise ValueError("nightly-admission")
    if _clock_regressed(state, context.authority.now):
        raise ValueError("nightly-clock-regression")
    validate_identity(context.authority.identity)
    state = reconcile(state, context.obligation, context.authority.now)
    if scope(context.reason) == "full":
        verify_full(candidate, context.authority)
        return state
    if (state.frozen is not False or context.cutover_qualified is not True
            or state.covered_due is None
            or utc(context.authority.now) >= utc(state.covered_due) + timedelta(days=2)
            or state.selector_sha256 != context.authority.identity["selector_sha256"]
            or state.policy_sha256 != fingerprint(context.authority)):
        raise ValueError("nightly-affected-frozen")
    if candidate.identity != context.authority.identity:
        raise ValueError("nightly-candidate-binding")
    verify_units(context.needs, candidate)
    return state


@dataclass(frozen=True, repr=False)
class Admission:
    """Existing coordinator supplies current authority and explicit qualified cutover."""

    reason: str
    authority: FullAuthority
    obligation: Window
    cutover_qualified: bool = False
    needs: object = None
