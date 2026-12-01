"""One-use request, worker receipt, encrypted context and quick audit selection bindings."""

import base64
import contextlib
import hashlib
import io
import json
import os
import types
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import linux_quick_return as quick_return
from kit.confinement import feedback_request
from kit.confinement.selection import binding, linux, quick_audit


class QuickSelectionTests(unittest.TestCase):
    def environment(self, root):
        event = root / "event.json"
        event.write_text(json.dumps({"inputs": {"platforms": "linux", "tests": "t01"}}))
        worker = root / "worker"
        (worker / "ci").mkdir(parents=True)
        (worker / "ci/diagnostic-targets.json").write_text(json.dumps({
            "schema_version": 1, "targets": {"t01": {"workspace": "runtime",
                "crate": "fixture-private-927", "kind": "lib"}}}))
        env = dict(CI_MODE="source", CI_SHA="a" * 40, REQUESTED_SOURCE_SHA="b" * 40,
                   GITHUB_RUN_ID="100", GITHUB_RUN_ATTEMPT="1", GITHUB_EVENT_PATH=str(event),
                   WORKER_PATH=str(worker), CARGO_HOME=str(worker / ".kd-cargo-home"),
                   RUST_ROOT=str(root / "rust"), NODE_BIN=str(root / "node"), RUNNER_TEMP=str(root))
        now = int(time.time())
        der = b"\x30\x82" + bytes(range(256)) * 2
        fingerprint = hashlib.sha256(der).hexdigest()
        env.update(REQUESTED_BASE_SHA="c" * 40, REQUESTED_BASE_BRANCH="main",
                   REQUESTED_FINGERPRINT="d" * 64, SOURCE_REPOSITORY_ID="98765",
                   GITHUB_REPOSITORY_ID="24680", KD_QUICK_ALLOWED_NONCE="f" * 64,
                   KD_QUICK_ALLOWED_EXPIRY=str(now + 3600),
                   KD_QUICK_ALLOWED_RECIPIENT_FINGERPRINT=fingerprint,
                   KD_QUICK_RECIPIENT_SPKI_B64=base64.b64encode(der).decode(),
                   GITHUB_WORKFLOW_REF="control/.github/workflows/core-linux-quick-return.yml@untrusted")
        profile = feedback_request.PROFILE_BY_KIND["linux_quick"]
        fields = dict(kind="linux_quick", concern=profile["concern"],
                      ci_repository_id="24680", workflow_path=profile["workflow_path"],
                      workflow_ref="refs/heads/untrusted", repository_id="98765", source_sha="b" * 40,
                      base_sha="c" * 40, control_sha="a" * 40, base_branch="main",
                      reviewed_diff_sha256="d" * 64, recipient_fingerprint=fingerprint,
                      nonce="f" * 64, expiry=now + 3600,
                      selection_sha256=binding.digest(binding.read(env, ("linux",))))
        request = feedback_request.create_request(fields, now=now)
        env.update(KD_QUICK_REQUEST_ID=request["request_id"],
                   KD_QUICK_ALLOWED_REQUEST_ID=request["request_id"])
        return env, self.controls(), request

    def controls(self):
        session = Mock()
        session.run_host.return_value = types.SimpleNamespace(exit_code=0, timed_out=False,
            stdout=b"test result: ok. 1 passed; 0 failed; 0 ignored\n", stderr=b"")
        return dict(SourceBuildRefusal=ValueError, _validate_cargo_lock_sources=Mock(),
                    _project_gate_directories=Mock(), _job_elapsed_seconds=lambda: 0, os=os,
                    linux_session=session, linux_probes=types.SimpleNamespace(LAUNCHER_SOURCE="launcher"),
                    PROJECT_GATE_LIMITS="project", PROJECT_GATE_TIMEOUT_SECONDS=1800,
                    PROJECT_GATE_BUDGET_SECONDS=19800, NPM_USER_CONFIG_NAME="user.npmrc",
                    NPM_GLOBAL_CONFIG_NAME="global.npmrc")

    def test_v2_request_payload_and_context_bind_the_same_selection(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            env, controls, request = self.environment(root)
            public = io.StringIO()
            with contextlib.redirect_stdout(public):
                self.assertEqual(linux.run(env, controls), 0)
            self.assertIn("status=verified", quick_return.run_preflight(env))
            payload, selected, passed, failed = quick_return.build_payload(
                root / "kd-records", env, request["request_id"])
            document = quick_return.unframe_payload(payload)
            self.assertEqual((selected, passed, failed), (1, 1, 0))
            self.assertEqual(document["selection_sha256"], request["selection_sha256"])
            self.assertEqual(document["selection"]["target_ids"], ["t01"])
            source = quick_return.source_binding(env)
            record = quick_return.crypto_input(payload, request["request_id"],
                env["KD_QUICK_RECIPIENT_SPKI_B64"], env["KD_QUICK_ALLOWED_RECIPIENT_FINGERPRINT"],
                source, int(time.time()), env["KD_QUICK_ALLOWED_NONCE"],
                int(env["KD_QUICK_ALLOWED_EXPIRY"]))
            self.assertEqual(record["context"]["selection_sha256"], request["selection_sha256"])
            self.assertNotIn("fixture-private", public.getvalue())
            receipt = json.loads((root / "kd-records/gates.json").read_text())
            receipt["selection"]["target_ids"] = ["t02"]
            (root / "kd-records/gates.json").write_text(json.dumps(receipt))
            with self.assertRaises(quick_return.QuickRefusal):
                quick_return.build_payload(root / "kd-records", env, request["request_id"])

    def test_changed_selection_cannot_reuse_the_authorised_request(self):
        with tempfile.TemporaryDirectory() as temporary:
            env, controls, request = self.environment(Path(temporary))
            event = Path(env["GITHUB_EVENT_PATH"])
            event.write_text(json.dumps({"inputs": {"platforms": "linux", "tests": "t02"}}))
            with self.assertRaises(quick_return.QuickRefusal):
                quick_return.run_preflight(env)

    def test_quick_auditor_rejects_mismatched_or_missing_selection_binding(self):
        with tempfile.TemporaryDirectory() as temporary:
            env, controls, request = self.environment(Path(temporary))
            expected = quick_audit.decorate({"fixed": "existing"}, env)
            self.assertEqual(quick_audit.base_expected(expected), {"fixed": "existing"})
            for invalid in (dict(expected, selection_sha256="0" * 64),
                            {key: value for key, value in expected.items() if key != "selection"}):
                with self.assertRaises((KeyError, ValueError)):
                    quick_audit.base_expected(invalid)


if __name__ == "__main__":
    unittest.main()
