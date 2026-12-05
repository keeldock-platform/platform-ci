"""Pure nightly deadlines and scope policy for the existing coordinator."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import re

from kit.ci.unit_results.manifest import canonical, validate_identity


def utc(value):
    """Reject naive clocks and convert an aware coordinator timestamp to UTC."""
    if type(value) is not datetime or value.utcoffset() is None:
        raise ValueError("nightly-clock")
    return value.astimezone(timezone.utc)


def digest(value):
    """Require an immutable content identity."""
    if type(value) is not str or re.fullmatch(r"[a-f0-9]{64}", value) is None:
        raise ValueError("nightly-digest")


@dataclass(frozen=True, repr=False)
class Window:
    """A UTC day due at midnight, with a bounded completion allowance."""

    due: datetime
    deadline: datetime

    def __post_init__(self):
        due, deadline = utc(self.due), utc(self.deadline)
        if (due != due.replace(hour=0, minute=0, second=0, microsecond=0)
                or not due < deadline <= due + timedelta(days=1)):
            raise ValueError("nightly-window")


def window(now, allowance=timedelta(hours=8)):
    """Derive the current nightly obligation without creating a timer or dispatch."""
    due = utc(now).replace(hour=0, minute=0, second=0, microsecond=0)
    return Window(due, due + allowance)


def current(obligation, now):
    """Reject old or future obligations rather than letting a caller hide a missed night."""
    if type(obligation) is not Window or obligation.due != window(now).due:
        raise ValueError("nightly-current-window")


def fingerprint(authority):
    """Bind qualified control, caller, selector and images while permitting new source SHAs."""
    validate_identity(authority.identity)
    fields = ("concern", "ci_repo", "workflow_id", "control_sha", "kit_sha", "selector_sha256")
    value = {key: authority.identity[key] for key in fields}
    value["images"] = authority.images
    return hashlib.sha256(canonical(value)).hexdigest()


def scope(reason):
    """Full/global/release inputs expand through the existing full planner owner."""
    if reason not in ("ordinary", "nightly", "release", "global", "unknown"):
        raise ValueError("nightly-scope")
    return "affected" if reason == "ordinary" else "full"


def concurrency(identity, reason):
    """Separate ordinary, nightly and release lanes using registered public concern aliases."""
    validate_identity(identity)
    scope(reason)
    group = reason if reason in ("nightly", "release") else "ordinary"
    return f'unit-{identity["concern"]}-{group}'
