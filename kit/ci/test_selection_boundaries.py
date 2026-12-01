"""Unmigrated authenticated protocols refuse selection-bearing records rather than ignore them."""

import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "kit/confinement"))
import capsule_frame
import feedback_request
import role_signer

SPEC = importlib.util.spec_from_file_location("selection_devlane_bundle", ROOT / "kit/devlane/bundle.py")
bundle = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(bundle)


class SelectionBoundaryTests(unittest.TestCase):
    def test_windows_roles_cannot_ignore_an_unsigned_or_new_schema_selection(self):
        subject = role_signer.build_binding_subject(b"producer", b"verifier", "a" * 64,
            "b" * 64, "c" * 40, "d" * 40, "e" * 64, "f" * 64)
        original = json.loads(subject)
        for schema in (1, 2):
            changed = dict(original, schema=schema, selection_sha256="0" * 64,
                           scope="diagnostic")
            with self.assertRaises(role_signer.Refusal):
                role_signer.parse_binding_subject(role_signer.canonical_json_subject(changed))
        self.assertEqual(role_signer.parse_binding_subject(subject), original)

    def test_capsule_manifest_extension_needs_a_versioned_cross_language_protocol(self):
        manifest = capsule_frame.Manifest(1, bytes(20), bytes(20), bytes(32), 0, ())
        encoded = capsule_frame.encode_manifest(manifest)
        self.assertEqual(encoded[0], 0xA8)
        self.assertEqual(capsule_frame.decode_manifest(encoded), manifest)
        proposed = b"\xa9" + encoded[1:] + b"\x09" + capsule_frame._cbor_bytes(bytes(32))
        with self.assertRaises(capsule_frame.CapsuleRefusal):
            capsule_frame.decode_manifest(proposed)
        native = (ROOT / "kit/confinement/capsule_frame.cs").read_text()
        self.assertIn("Require(map.Count == 8, RefusalCode.Structure)", native)

    def test_devlane_authenticated_profile_cannot_be_overridden_by_a_public_selection(self):
        original = dict(format="kd-public-devlane-aesgcm-v2", repository_id="123",
            control_sha="a" * 40, workflow_path=".github/workflows/devlane-encrypted.yml",
            platform="linux", profile="core-rust", wave_id="a" * 32, bundle_id="b" * 32,
            fetch_sha256="c" * 64, expires=1800000000)
        self.assertEqual(bundle._valid_bindings(original), original)
        for extra in ({"selection_sha256": "d" * 64}, {"scope": "diagnostic"},
                      {"platforms": ["linux"]}, {"tests": ["t01"]}):
            with self.assertRaises(bundle.Refusal):
                bundle._valid_bindings(dict(original, **extra))
        with self.assertRaises(bundle.Refusal):
            bundle._manifest(b'{"schema":3,"scope":"diagnostic"}', {}, {})

    def test_whitespace_patch_request_cannot_be_reused_for_cargo_test_results(self):
        with self.assertRaises(feedback_request.RequestRefusal):
            feedback_request.selection_fields(dict(kind="rust_patch", selection_sha256="a" * 64), ())


if __name__ == "__main__":
    unittest.main()
