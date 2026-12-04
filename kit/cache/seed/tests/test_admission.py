"""Disabled pilot, exact provider identity, current generations and domain-separated naming."""

import copy
import contextlib
import io
import json
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from kit.cache.seed import admission, producer, runtime


def fixture():
    env = dict(GITHUB_REPOSITORY="fixture/control", GITHUB_REPOSITORY_ID="1",
        GITHUB_ACTOR_ID="2", GITHUB_TRIGGERING_ACTOR="owner", GITHUB_SHA="a" * 40,
        GITHUB_WORKFLOW_REF="fixture/control/.github/workflows/source-ci.yml@refs/heads/main",
        GITHUB_REF="refs/heads/main", GITHUB_RUN_ATTEMPT="1", GITHUB_RUN_ID="3",
        GITHUB_EVENT_NAME="workflow_dispatch", RUNNER_ENVIRONMENT="github-hosted",
        GITHUB_ACTIONS="true", REVIEWED_SEED_CONTROL_SHA="a" * 40, REVIEWED_SEED_RUN_ID="3")
    value = dict(enabled=True, service_roles_qualified=True, publication_qualified=True,
        qualified_venues=["windows"], consumer={name: env[name] for name in
            ("GITHUB_REPOSITORY", "GITHUB_REPOSITORY_ID", "GITHUB_ACTOR_ID",
             "GITHUB_TRIGGERING_ACTOR", "GITHUB_WORKFLOW_REF")})
    entry = dict(epoch=1, generation=2, key="unused", identity_commitment="b" * 64,
        ciphertext_sha256="a" * 64, ciphertext_bytes=admission.BUCKETS[0],
        recipe_commitment="c" * 64, issued_at=int(time.time()) - 1,
        expires_at=int(time.time()) + 100)
    value["entries"] = dict(windows=entry)
    return value, env


class AdmissionTests(unittest.TestCase):
    def test_producer_refuses_local_before_any_tool_or_directory(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = io.StringIO()
            with patch.dict("os.environ", dict(RUNNER_TEMP=temporary), clear=True), \
                    contextlib.redirect_stdout(output):
                self.assertEqual(producer.main(), 2)
            self.assertEqual(output.getvalue(), "SEED_HOSTED_ONLY\n")
            self.assertFalse(any(Path(temporary).iterdir()))

    def test_checked_in_policy_is_disabled_and_prepare_does_not_create_restore_root(self):
        self.assertIs(admission.policy()["enabled"], False)
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "output"
            with patch.dict("os.environ", dict(RUNNER_TEMP=temporary, GITHUB_OUTPUT=str(output)),
                            clear=True):
                runtime.prepare()
                self.assertFalse(runtime.state().exists())
            self.assertEqual(output.read_text(), "eligible=false\n")

    def test_exact_binding_refuses_each_provider_change_and_unqualified_service(self):
        value, env = fixture()
        self.assertEqual(admission.authorize(value, "consumer", "windows", env)["generation"], 2)
        for name in env:
            with self.subTest(name=name):
                altered = dict(env, **{name: "foreign"})
                with self.assertRaises(ValueError):
                    admission.authorize(value, "consumer", "windows", altered)
        for name in ("enabled", "service_roles_qualified", "publication_qualified"):
            altered = copy.deepcopy(value)
            altered[name] = False
            with self.assertRaises(ValueError):
                admission.authorize(altered, "consumer", "windows", env)

    def test_expired_or_old_generation_and_wrong_identity_refuse(self):
        value, env = fixture()
        entry = value["entries"]["windows"]
        identity, secret = dict(venue="windows", locks={"Cargo.lock": "a" * 64}), "b" * 64
        entry["key"] = admission.key(entry, identity, secret)
        entry["identity_commitment"] = entry["key"].rsplit("-", 1)[1]
        admission.bind(entry, identity, secret)
        for altered in (dict(entry, generation=1), dict(entry, epoch=2)):
            with self.assertRaises(ValueError):
                admission.bind(altered, identity, secret)
        with self.assertRaises(ValueError):
            admission.bind(entry, dict(identity, venue="macos-intel"), secret)
        entry["expires_at"] = entry["issued_at"]
        with self.assertRaises(ValueError):
            admission.authorize(value, "consumer", "windows", env)

    def test_duplicate_json_and_float_identity_refuse_and_domains_differ(self):
        with self.assertRaises(ValueError):
            admission.decode(b'{"a":1,"a":2}')
        with self.assertRaises(ValueError):
            admission.canonical(dict(value=1.5))
        first = admission.commitment("a" * 64, b"keeldock/seed/key/v1", {"a": 1})
        second = admission.commitment("a" * 64, b"keeldock/seed/recipe/v1", {"a": 1})
        self.assertNotEqual(first, second)

    def test_secret_names_are_removed_even_when_empty(self):
        env = {name: "" for name in runtime.NAMES}
        runtime.take(env)
        self.assertFalse(env)

    def test_external_current_record_cannot_override_reviewed_qualification_gates(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "policy.json"
            gate = admission.policy()
            gate["enabled"] = True
            path.write_text(json.dumps(gate))
            with patch.object(admission, "ROOT", path):
                with self.assertRaises(ValueError):
                    admission.policy()
                current = dict(entries={}, allowed_signers="", producer={}, consumer={})
                admitted = admission.policy(json.dumps(current))
                self.assertFalse(admitted["service_roles_qualified"])
                with self.assertRaises(ValueError):
                    admission.policy(json.dumps(dict(current, service_roles_qualified=True)))
