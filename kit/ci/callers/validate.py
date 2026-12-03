"""Reusable in-process candidate entry point; outputs remain source-free and non-admitting."""

import json
from pathlib import Path

from kit.ci.unit_results import admission
from kit.ci.unit_results import matrix as scheduling

from .authority import check

BOUNDARIES = frozenset(("acquire", "capture", "seal"))
COMPATIBILITY = json.loads(Path(__file__).with_name("compatibility.json").read_text())


def validate(context, authority, evidence, needs):
    """Compose trusted boundary outcomes and the existing exact-work result verifier.

    context/authority and needs come from trusted workflow composition, not source input or
    uploaded result bodies. Acquisition/capture/sealing remain maintained runner owners.
    This entry point does not confer source authority or qualify affected admission.
    """
    check(context, authority)
    if type(evidence) is not admission.Evidence or evidence.identity != authority.identity:
        raise ValueError("caller-identity")
    if evidence.identity["kit_sha"] != COMPATIBILITY["unit_result_sha"]:
        raise ValueError("caller-kit-generation")
    if type(needs) is not dict or not BOUNDARIES <= set(needs):
        raise ValueError("caller-boundary")
    for boundary in BOUNDARIES:
        if type(needs[boundary]) is not dict or needs[boundary].get("result") != "success":
            raise ValueError("caller-boundary")
    admission.verify({k: v for k, v in needs.items() if k not in BOUNDARIES}, evidence)
    return scheduling.matrix(evidence.manifest)
