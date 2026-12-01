"""The reviewed Mac worker publishes diagnostic counts without a full-contract identity."""

import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "kit/confinement"))
from selection import binding, macos, publication
import macos_core_contract as contract
import macos_private_validation as private
import macos_public_audit as audit


class MacSelectionTests(unittest.TestCase):
    def environment(self, root):
        event = root / "event.json"
        event.write_text(json.dumps({"inputs": {"platforms": "macos", "tests": "t01"}}))
        return dict(GITHUB_EVENT_PATH=str(event), CI_SHA="a" * 40, GITHUB_SHA="a" * 40,
            GITHUB_REPOSITORY="keeldock-platform/platform-ci", GITHUB_EVENT_NAME="workflow_dispatch",
            GITHUB_REF="refs/heads/main", GITHUB_RUN_ID="100", GITHUB_RUN_ATTEMPT="1",
            GITHUB_WORKFLOW_REF="keeldock-platform/platform-ci/"
                ".github/workflows/macos-core-contract.yml@refs/heads/main",
            REQUESTED_SOURCE_SHA="b" * 40, REQUESTED_BASE_SHA="c" * 40,
            REQUESTED_BASE_BRANCH="main", ImageOS="macos-15-arm64", ImageVersion="15.8.2",
            SOURCE_REPOSITORY_ID=audit.BOOTSTRAP_SOURCE_REPOSITORY_IDS["core-contract"],
            CORE_CONTRACT_REVIEWED_DIFF_SHA256="d" * 64, DRIVER_EXIT_STATUS="0")

    def context(self, root, environment):
        project = root / "project"
        (project / "ci").mkdir(parents=True)
        (project / "ci/diagnostic-targets.json").write_text(json.dumps({
            "schema_version": 1, "targets": {"t01": {"workspace": "runtime", "crate":
                "fixture-private-927", "kind": "lib"}}}))
        reviewed, rust = Mock(), Mock()
        rust._run_worker_command.return_value = types.SimpleNamespace(
            returncode=0, stdout=b"test result: ok. 1 passed; 0 failed; 0 ignored\n", stderr=b"")
        controls = dict(Refusal=contract.Refusal, _prepare_cargo_registry=Mock(),
                        _load_control_sibling=Mock(return_value=reviewed),
                        MAX_TEST_COMMAND_SECONDS=300)
        return dict(source=project, tools={"cargo": "/trusted/cargo"}, controls=controls,
            environment={}, uid=502, host_toolchain={"python": "/trusted/python"},
            capability=object(), deadline=1000, rust=rust, capture_failure=False,
            include_runtime=True, include_parser=False), reviewed

    def test_selected_commands_keep_the_original_worker_and_census(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            env = self.environment(root)
            context, reviewed = self.context(root, env)
            with patch.dict(os.environ, env, clear=True), contextlib.redirect_stdout(io.StringIO()):
                result = macos.run(context)
            argv = context["rust"]._run_worker_command.call_args.args[0]
            self.assertEqual(argv, ("/trusted/cargo", "test", "--offline", "--locked",
                "--no-fail-fast", "--manifest-path", str(context["source"] / "runtime/Cargo.toml"), "-p",
                "fixture-private-927", "--lib"))
            self.assertTrue(publication.diagnostic(result))
            reviewed._worker_census.assert_called_once_with(502, "/trusted/python", "workspace_tests")

    def test_diagnostic_receipt_is_bound_and_refused_by_full_success_decoder(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            env = self.environment(root)
            chosen = binding.read(env, ("macos",))
            gates = dict(binding.record(env, chosen), outcomes=["passed"])
            context = dict(gates=gates, environ=env, network_captured=True, summary_guard_passed=True,
                binding={"image_os": env["ImageOS"], "image_version": env["ImageVersion"]},
                lease_record={"repository_id": env["SOURCE_REPOSITORY_ID"]}, diff_sha256="d" * 64)
            payload = publication.encode(context)
            prefix, status = publication.publication(payload, None)
            self.assertEqual((prefix, status), ("KD-CORE-DIAGNOSTIC ", 0))
            raw = prefix.encode() + payload + b"\n"
            value = publication.validate_public(raw, env)
            self.assertEqual(value["selection"]["target_ids"], ["t01"])
            self.assertNotIn(b"fixture-private", raw)
            with patch.object(audit, "_core_contract_context", return_value={}):
                output = io.BytesIO()
                self.assertEqual(audit.publish_core_contract_receipt(env, io.BytesIO(raw), output), 0)
                self.assertEqual(output.getvalue(), raw)
            context["gates"]["outcomes"] = ["failed"]
            failed = b"KD-CORE-DIAGNOSTIC " + publication.encode(context) + b"\n"
            with patch.object(audit, "_core_contract_context", return_value={}):
                self.assertEqual(audit.publish_core_contract_receipt(
                    dict(env, DRIVER_EXIT_STATUS="1"), io.BytesIO(failed), io.BytesIO()), 0)
            with self.assertRaises(ValueError):
                publication.validate_public(failed, env)

            full_context = audit._core_contract_context(env, require_protected_binding=False)
            with self.assertRaises(audit.AuditRefusal):
                audit._core_contract_success_value(payload, full_context, None, None)
            for field in ("CI_SHA", "REQUESTED_SOURCE_SHA", "GITHUB_RUN_ID", "GITHUB_WORKFLOW_REF"):
                with self.assertRaises(ValueError):
                    publication.validate_public(raw, dict(env, **{field: "changed"}))

    def test_build_diagnostics_selects_tests_and_encrypted_payload_refuses_full_identity(self):
        import macos_feedback_producer as producer
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            env = self.environment(root)
            context, reviewed = self.context(root, env)
            context["capture_failure"] = True
            with patch.dict(os.environ, env, clear=True):
                result = macos.run(context)
                payload = producer.build_diagnostic_payload(result)
                self.assertEqual(contract._extend_build_diagnostic_outcome(result, None), result)
            value = json.loads(payload)
            self.assertEqual(value["admission"], "never")
            self.assertEqual(value["selection"]["target_ids"], ["t01"])
            self.assertEqual(value["outcomes"], ["passed"])
            self.assertNotIn(b"fixture-private", payload)

    def test_machine_only_build_diagnostics_retains_the_entire_original_profile(self):
        from selection.feedback import full_payload
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            env = self.environment(root)
            Path(env["GITHUB_EVENT_PATH"]).write_text(json.dumps({"inputs": {"platforms": "macos"}}))
            with patch.dict(os.environ, env, clear=True):
                self.assertIsNone(macos.run(dict(controls={"Refusal": contract.Refusal},
                                                capture_failure=True)))
                full = b"original-full-profile-and-node-gates"
                wrapped = full_payload(full)
            self.assertTrue(wrapped.startswith(b"DIAGNOSTIC "))
            self.assertTrue(wrapped.endswith(full))
            self.assertEqual(json.loads(wrapped.split(b"\n")[0][11:])["admission"], "never")

    def test_invalid_map_stops_before_any_worker_command(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            env = self.environment(root)
            context, reviewed = self.context(root, env)
            (context["source"] / "ci/diagnostic-targets.json").write_text('{}')
            with patch.dict(os.environ, env, clear=True), self.assertRaises(contract.Refusal):
                macos.run(context)
            context["rust"]._run_worker_command.assert_not_called()

    def test_default_does_not_read_the_private_map_and_full_prefix_is_unchanged(self):
        with patch.dict(os.environ, {}, clear=True), patch.object(binding.target_map, "read") as read:
            self.assertIsNone(macos.run({"controls": {"Refusal": contract.Refusal}}))
            read.assert_not_called()
        self.assertEqual(publication.publication(b'{"schema_version":1}', None),
                         ("KD-CORE-CONTRACT ", 0))

    def test_only_the_fixed_inert_map_file_is_added_to_the_snapshot(self):
        self.assertEqual(private._core_contract_admin_mode("ci/diagnostic-targets.json"), "100644")
        for path in ("ci/other.json", "ci/diagnostic-targets.py", "ci/../diagnostic-targets.json"):
            self.assertIsNone(private._core_contract_admin_mode(path))


if __name__ == "__main__":
    unittest.main()
