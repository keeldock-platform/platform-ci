"""Coordinator expectations bind actual API title/actor and never originate from artifacts."""

import copy
import unittest
from unittest.mock import patch

from kit.ci.unit_results import coordinator, local
from kit.ci.unit_results.tests import factory


class CoordinatorTests(unittest.TestCase):
    def test_current_provider_identity_and_wrong_actor_request_fork_refusals(self):
        identity = factory.identity()
        repository = "keeldock-platform/platform-ci"
        caller = dict(repository=repository, id=123, workflow_id=identity["workflow_id"],
                      workflow_path=".github/workflows/source-ci.yml", actor="operator")
        registration = dict(caller=caller, concern=identity["concern"], incident=False,
            capacity_available=True, control_sha=identity["control_sha"],
            kit_sha=identity["kit_sha"],
            composition_sha256=identity["composition_sha256"])
        inputs = {name: identity[name] for name in
                  ("concern", "source_sha", "base_sha", "purpose", "request_id")}
        inputs.update(selector="all", request_digest="e" * 64)
        dispatch = dict(ref="main", inputs=inputs)
        title = "/".join(("kd", inputs["concern"], inputs["purpose"],
                          inputs["request_id"], inputs["request_digest"]))
        run = dict(id=int(identity["run_id"]), run_attempt=identity["attempt"],
            workflow_id=int(identity["workflow_id"]), event="workflow_dispatch",
            head_sha=identity["control_sha"], path=".github/workflows/source-ci.yml",
            head_branch="main", status="completed", conclusion="success", display_title=title,
            actor=dict(login="operator"), triggering_actor=dict(login="operator"),
            repository=dict(id=123, full_name=repository, fork=False))
        with patch.object(local, "_api", return_value=run):
            current = coordinator.authority(registration, dispatch, identity["run_id"])
            self.assertEqual(current.identity["ci_repo"], repository)
            self.assertEqual(current.identity["request_id"], identity["request_id"])
        for key, value in (("display_title", "other-request"), ("actor", dict(login="other")),
                           ("triggering_actor", dict(login="other")),
                           ("repository", dict(id=123, full_name=repository, fork=True))):
            wrong = copy.deepcopy(run)
            wrong[key] = value
            with patch.object(local, "_api", return_value=wrong), self.assertRaises(ValueError):
                coordinator.authority(registration, dispatch, identity["run_id"])


if __name__ == "__main__":
    unittest.main()
