"""Scheduled nightly request synthesis, release freeze switch, and admission binding."""

import copy
import hashlib
import json
import os
from pathlib import Path
import re
import unittest
from unittest.mock import patch

from kit.ci.nightly import schedule
from kit.ci.unit_results import coordinator, local, manifest
from kit.ci.unit_results.tests import factory as units
from kit.ci.unit_route import cli

ROOT = Path(__file__).resolve().parents[4]
UUID_V4 = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}")
CONTROL_SHA = "1" * 40
SOURCE_SHA = "2" * 40
BASE_SHA = "3" * 40


class _StubControl:
    def __init__(self):
        self.calls = []

    def call(self, name, payload):
        self.calls.append((name, payload))
        return {"request_digest": payload["inputs"]["request_digest"]}


class NightlyScheduleTests(unittest.TestCase):
    def test_nightly_inputs_are_deterministic_and_match_canonical_digest(self):
        first = schedule.nightly_inputs("42", CONTROL_SHA, SOURCE_SHA, BASE_SHA)
        second = schedule.nightly_inputs("42", CONTROL_SHA, SOURCE_SHA, BASE_SHA)
        other = schedule.nightly_inputs("43", CONTROL_SHA, SOURCE_SHA, BASE_SHA)
        self.assertEqual(first, second)
        self.assertNotEqual(first["request_id"], other["request_id"])
        self.assertRegex(first["request_id"], UUID_V4)
        self.assertEqual(first["concern"], "core")
        self.assertEqual(first["mode"], "full")
        self.assertEqual(first["purpose"], "admission")
        self.assertEqual(first["platforms"], "all")
        self.assertEqual(first["selector"], "all")
        self.assertEqual(first["kit_api"], "1")
        without = {key: value for key, value in first.items() if key != "request_digest"}
        expected = hashlib.sha256(manifest.canonical(without)).hexdigest()
        self.assertEqual(first["request_digest"], expected)
        for bad in (("0", CONTROL_SHA, SOURCE_SHA, BASE_SHA),
                    ("42", "bad", SOURCE_SHA, BASE_SHA),
                    ("42", CONTROL_SHA, "bad", BASE_SHA),
                    ("42", CONTROL_SHA, SOURCE_SHA, "bad")):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                schedule.nightly_inputs(*bad)

    def test_resolve_inputs_handles_schedule_and_refuses_wrong_ref_or_disabled(self):
        env = dict(GITHUB_EVENT_NAME="schedule", GITHUB_REF="refs/heads/main",
                   GITHUB_RUN_ID="77", GITHUB_SHA=CONTROL_SHA,
                   REVIEWED_SOURCE_SHA=SOURCE_SHA, REVIEWED_BASE_SHA=BASE_SHA)
        resolved = schedule.resolve_inputs(env)
        self.assertEqual(resolved, schedule.nightly_inputs("77", CONTROL_SHA, SOURCE_SHA, BASE_SHA))
        for override in (dict(GITHUB_REF="refs/heads/develop"),
                         dict(UNIT_NIGHTLY_ENABLED="false"),
                         dict(REVIEWED_SOURCE_SHA="")):
            with self.subTest(override=override), self.assertRaises(ValueError):
                schedule.resolve_inputs(dict(env, **override))

    def test_release_freeze_blocks_non_release_and_allows_release_and_nightly(self):
        ordinary = dict(concern="core", source_sha=SOURCE_SHA, base_sha=BASE_SHA,
                        mode="full", purpose="admission", platforms="all", selector="all")
        base_env = dict(GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_REF="refs/heads/main")
        for flag in ("", "false"):
            schedule.enforce_release_freeze(dict(base_env, UNIT_RELEASE_FREEZE=flag), ordinary)
        for flag in ("true", "1", "yes"):
            with self.subTest(flag=flag), self.assertRaisesRegex(ValueError, "release-freeze"):
                schedule.enforce_release_freeze(dict(base_env, UNIT_RELEASE_FREEZE=flag), ordinary)
        frozen = dict(base_env, UNIT_RELEASE_FREEZE="true", UNIT_RELEASE_SHA=SOURCE_SHA)
        schedule.enforce_release_freeze(frozen, ordinary)
        schedule.enforce_release_freeze(frozen, dict(ordinary, mode="candidate"))
        schedule.enforce_release_freeze(
            dict(frozen, GITHUB_EVENT_NAME="schedule"),
            schedule.nightly_inputs("10", CONTROL_SHA, SOURCE_SHA, BASE_SHA),
        )
        blocked = (
            (frozen, dict(ordinary, mode="quick")),
            (frozen, dict(ordinary, mode="affected")),
            (frozen, dict(ordinary, mode="unit")),
            (frozen, dict(ordinary, purpose="feedback")),
            (frozen, dict(ordinary, concern="canary")),
            (frozen, dict(ordinary, source_sha="9" * 40)),
            (frozen, dict(ordinary, selector="v1:" + "a" * 64 + ":0")),
            (dict(frozen, GITHUB_REF="refs/heads/develop"), dict(ordinary, mode="candidate")),
            (dict(frozen, UNIT_RELEASE_SHA=""), ordinary),
        )
        for env, payload in blocked:
            with self.subTest(payload=payload, ref=env["GITHUB_REF"]):
                with self.assertRaisesRegex(ValueError, "release-freeze"):
                    schedule.enforce_release_freeze(env, payload)

    def test_route_cli_inputs_integrates_schedule_and_freeze(self):
        env = dict(GITHUB_EVENT_NAME="schedule", GITHUB_REF="refs/heads/main",
                   GITHUB_REF_NAME="main", GITHUB_RUN_ID="99", GITHUB_SHA=CONTROL_SHA,
                   REVIEWED_SOURCE_SHA=SOURCE_SHA, REVIEWED_BASE_SHA=BASE_SHA)
        control = _StubControl()
        with patch.dict(os.environ, env, clear=True):
            value = cli.inputs(control)
        self.assertEqual(value["mode"], "full")
        self.assertEqual(control.calls[0][0], "request")
        self.assertEqual(control.calls[0][1]["ref"], "main")
        blocked_env = dict(GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_REF="refs/heads/main",
                           GITHUB_REF_NAME="main", UNIT_RELEASE_FREEZE="true",
                           UNIT_INPUTS=json.dumps(value))
        with patch.dict(os.environ, blocked_env, clear=True):
            with self.assertRaisesRegex(ValueError, "release-freeze"):
                cli.inputs(_StubControl())

    def test_coordinator_and_local_admit_scheduled_nightly_through_same_path(self):
        identity = units.identity()
        inputs = schedule.nightly_inputs(identity["run_id"], identity["control_sha"],
                                         identity["source_sha"], identity["base_sha"])
        repository = "keeldock-platform/platform-ci"
        caller = dict(repository=repository, id=123, workflow_id=identity["workflow_id"],
                      workflow_path=".github/workflows/source-ci.yml", actor="operator")
        registration = dict(caller=caller, concern="core", incident=False,
                            capacity_available=True, control_sha=identity["control_sha"],
                            kit_sha=identity["kit_sha"],
                            composition_sha256=identity["composition_sha256"])
        dispatch = dict(ref="main", event="schedule", inputs=inputs)
        run = dict(id=int(identity["run_id"]), run_attempt=identity["attempt"],
                   workflow_id=int(identity["workflow_id"]), event="schedule",
                   head_sha=identity["control_sha"], path=".github/workflows/source-ci.yml",
                   head_branch="main", status="completed", conclusion="success",
                   display_title=schedule.nightly_title(identity["run_id"], identity["attempt"]),
                   actor=dict(login="operator"), triggering_actor=dict(login="operator"),
                   repository=dict(id=123, full_name=repository, fork=False))
        with patch.object(local, "_api", return_value=run):
            current = coordinator.authority(registration, dispatch, identity["run_id"])
        self.assertEqual(current.event, "schedule")
        self.assertEqual(current.identity["request_id"], inputs["request_id"])
        for bad_dispatch, bad_run in (
            (dict(dispatch, ref="experiment/ci-unit-l9-1203"), run),
            (dispatch, dict(run, display_title="kd/core/nightly/wrong/1")),
            (dispatch, dict(run, event="workflow_dispatch")),
            (dict(dispatch, inputs=dict(inputs, request_id="00000000-0000-4000-8000-000000000000")),
             run),
        ):
            with self.subTest(bad_dispatch=bad_dispatch["ref"], title=bad_run["display_title"]):
                with patch.object(local, "_api", return_value=copy.deepcopy(bad_run)):
                    with self.assertRaises(ValueError):
                        coordinator.authority(registration, bad_dispatch, identity["run_id"])

    def test_source_ci_workflow_wires_nightly_schedule_and_release_freeze(self):
        workflow = (ROOT / ".github/workflows/source-ci.yml").read_text(encoding="utf-8")
        self.assertEqual(len(list((ROOT / ".github/workflows").iterdir())), 25)
        for token in ("schedule:", "cron: '17 2 * * *'", "unit-core-nightly",
                      "cancel-in-progress: false", "release-freeze:", "RELEASE_FREEZE_ACTIVE",
                      "(vars.UNIT_RELEASE_FREEZE != '' && vars.UNIT_RELEASE_FREEZE != 'false')",
                      "vars.UNIT_RELEASE_SHA", "vars.UNIT_NIGHTLY_ENABLED",
                      "kd/core/nightly/{0}/{1}",
                      "source_sha: ${{ steps.route.outputs.source_sha }}",
                      "base_sha: ${{ steps.route.outputs.base_sha }}",
                      "needs.plan.outputs.source_sha", "needs.plan.outputs.base_sha"):
            self.assertIn(token, workflow)
        self.assertNotIn("vars.UNIT_RELEASE_FREEZE == 'true'", workflow)
        top_env = workflow.split("concurrency:", 1)[0].split("\nenv:\n", 1)[1]
        self.assertNotIn("SOURCE_SHA:", top_env)
        self.assertNotIn("BASE_SHA:", top_env)


if __name__ == "__main__":
    unittest.main()
