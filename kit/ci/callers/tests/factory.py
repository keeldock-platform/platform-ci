"""Synthetic caller identities composed with existing canonical-owner result fixtures."""

import json
from pathlib import Path

from kit.ci.callers.authority import Authority, Sources
from kit.ci.unit_results import admission, manifest
from kit.ci.unit_results.tests import factory as results


def callers():
    return json.loads((Path(__file__).parent / "fixtures" / "callers.json").read_text())


def candidate(caller):
    identity = results.identity()
    identity["ci_repo"] = caller["repository"]
    identity["url"] = f'https://github.com/{identity["ci_repo"]}/actions/runs/456'
    sources = Sources("sample-read", "default-read", {"sample": "SOURCE_READ_01"},
                      frozenset(("SOURCE_READ_01",)))
    authority = Authority(identity, caller["repository_id"], "refs/heads/main",
                          ".github/workflows/source-ci.yml", sources)
    context = {
        "repository": identity["ci_repo"], "repository_id": caller["repository_id"],
        "ref": authority.ref, "workflow_sha": identity["control_sha"],
        "workflow_ref": f'{identity["ci_repo"]}/{authority.workflow}@{authority.ref}',
        "run_id": "456", "attempt": 1, "event_name": "workflow_dispatch", "fork": False,
    }
    expected = manifest.build(results.plan(2), identity, results.classification())
    evidence = admission.Evidence(expected, results.results(expected), identity, expected.sha256)
    needs = results.needs(expected)
    needs.update({name: {"result": "success"} for name in ("acquire", "capture", "seal")})
    return context, authority, evidence, needs
