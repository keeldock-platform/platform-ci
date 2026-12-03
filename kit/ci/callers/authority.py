"""Caller authority checks at the trusted composition root; never infer trust from results."""

from dataclasses import dataclass
import re

from kit.ci.unit_results.manifest import validate_identity


@dataclass(frozen=True, repr=False)
class Sources:
    """Trusted source-job policy; available slots are checked nonempty by acquisition."""

    caller_environment: str | None
    reusable_environment: str
    slots: dict
    available: frozenset


@dataclass(frozen=True, repr=False)
class Authority:
    """Independently reviewed caller and current request identity, supplied privately."""

    identity: dict
    repository_id: str
    ref: str
    workflow: str
    sources: Sources


def check(context, authority):
    """Bind the actual GitHub context to caller policy before source credentials are read."""
    if type(authority) is not Authority or type(context) is not dict:
        raise ValueError("caller-authority")
    validate_identity(authority.identity)
    if any(type(value) is not str for value in (authority.repository_id, authority.ref,
                                               authority.workflow)):
        raise ValueError("caller-policy")
    identity = authority.identity
    expected = {
        "repository": identity["ci_repo"], "repository_id": authority.repository_id,
        "ref": authority.ref, "workflow_sha": identity["control_sha"],
        "workflow_ref": f'{identity["ci_repo"]}/{authority.workflow}@{authority.ref}',
        "run_id": identity["run_id"], "attempt": identity["attempt"],
        "event_name": "workflow_dispatch", "fork": False,
    }
    if (not re.fullmatch(r"[1-9][0-9]{0,19}", authority.repository_id)
            or authority.ref not in ("refs/heads/main", "refs/heads/untrusted")
            or re.fullmatch(r"\.github/workflows/[a-z0-9-]+\.yml", authority.workflow) is None):
        raise ValueError("caller-policy")
    if any(type(context.get(k)) is not type(v) or context[k] != v for k, v in expected.items()):
        raise ValueError("caller-context")
    if any(context.get(k) not in (None, "", "false", "0", False)
           for k in ("ACTIONS_STEP_DEBUG", "ACTIONS_RUNNER_DEBUG", "RUNNER_DEBUG")):
        raise ValueError("caller-debug")
    if type(authority.sources) is not Sources:
        raise ValueError("caller-credentials")
    source = authority.sources
    environment(source.caller_environment, source.reusable_environment)
    credential_slots(source.slots, source.available)


def environment(caller, reusable):
    """Caller environment overrides the reusable default, including an invalid empty value."""
    value = caller if caller is not None else reusable
    if type(value) is not str or re.fullmatch(r"[a-z][a-z0-9-]{0,63}", value) is None:
        raise ValueError("caller-environment")
    return value


def credential_slots(sources, available):
    """Check scoped named slots privately; never accept or return credential material."""
    if (type(sources) is not dict or not 1 <= len(sources) <= 32
            or type(available) is not frozenset):
        raise ValueError("caller-credentials")
    slots = list(sources.values())
    if any(type(alias) is not str or re.fullmatch(r"[a-z][a-z0-9-]{0,63}", alias) is None
           for alias in sources):
        raise ValueError("caller-credentials")
    if any(type(slot) is not str or re.fullmatch(r"SOURCE_READ_(?:0[1-9]|[12][0-9]|3[0-2])",
                                              slot) is None for slot in slots):
        raise ValueError("caller-credentials")
    if len(set(slots)) != len(slots) or not set(slots) <= available:
        raise ValueError("caller-credentials")
