"""Owner composition uses temporary keys only; keys never reach output and pins stay exact."""

import contextlib
import io
import json
import os
import stat
import tempfile
import time
import unittest
from pathlib import Path

from kit.cache.seed import admission, owner

SECRET = "ab" * 32


def recipe(venue="windows"):
    return dict(identity=dict(venue=venue, builder_control_sha="a" * 40,
                              locks={"Cargo.lock": "c" * 64}), lock="version = 4\n", packages=[])


class OwnerTests(unittest.TestCase):
    def test_compose_is_bound_to_admission_key_and_commitments(self):
        spec = owner.Generation(1, 2, 100)
        _, identity, entry = owner.compose(recipe(), SECRET, "windows", spec)
        admission.bind(entry, identity, SECRET)
        self.assertIsNone(entry["ciphertext_bytes"])
        self.assertEqual(entry["expires_at"] - entry["issued_at"], owner.TTL)
        self.assertEqual(entry["recipe_commitment"], admission.commitment(
            SECRET, b"keeldock/seed/recipe/v1", recipe()))
        with self.assertRaises(ValueError):
            owner.compose(recipe("macos-intel"), SECRET, "windows", spec)

    def test_pin_requires_same_key_bucket_and_digest_and_changes_nothing_else(self):
        spec = owner.Generation(1, 2, int(time.time()))
        _, _, entry = owner.compose(recipe(), SECRET, "windows", spec)
        current = dict(entries=dict(windows=entry), allowed_signers="s")
        pointer = dict(entry, ciphertext_bytes=admission.BUCKETS[0], ciphertext_sha256="d" * 64)
        merged = owner.pin(current, pointer, "windows")
        self.assertEqual(merged["entries"]["windows"]["ciphertext_sha256"], "d" * 64)
        self.assertIsNone(current["entries"]["windows"]["ciphertext_sha256"])
        for bad in (dict(pointer, key="x"), dict(pointer, ciphertext_bytes=5),
                    dict(pointer, ciphertext_sha256="zz"), dict(pointer, generation=9)):
            with self.assertRaises(ValueError):
                owner.pin(current, bad, "windows")

    def test_cli_writes_private_new_files_refuses_ci_and_never_prints_keys(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "recipe.json").write_text(json.dumps(recipe()))
            (root / "hmac").write_text(SECRET + "\n")
            out = root / "composed"
            args = ["compose", "--recipe", str(root / "recipe.json"), "--hmac-file",
                    str(root / "hmac"), "--venue", "windows", "--output", str(out),
                    "--epoch", "1", "--generation", "1"]
            buffer = io.StringIO()
            with contextlib.redirect_stdout(buffer):
                self.assertEqual(owner.main(args), 0)
                self.assertEqual(owner.main(args), 1)
            self.assertNotIn(SECRET, buffer.getvalue())
            self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o700)
            for file in out.iterdir():
                self.assertEqual(stat.S_IMODE(file.stat().st_mode), 0o600)
            os.environ["CI"] = "true"
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(owner.main(args), 2)
            finally:
                del os.environ["CI"]

    def test_per_venue_identity_secret_and_single_identity_both_resolve(self):
        one = json.dumps(dict(venue="windows"))
        both = json.dumps(dict(venues=dict(windows=dict(venue="windows"),
                                           fedora=dict(venue="fedora"))))
        self.assertEqual(admission.identity_for(one, "windows")["venue"], "windows")
        self.assertEqual(admission.identity_for(both, "fedora")["venue"], "fedora")
        for text, venue in ((one, "fedora"), (both, "arch")):
            with self.assertRaises(ValueError):
                admission.identity_for(text, venue)

    def test_merge_identity_builds_multi_venue_secret_readable_by_admission(self):
        win = recipe("windows")["identity"]
        mac = recipe("macos-intel")["identity"]
        fed = recipe("fedora")["identity"]
        self.assertEqual(owner.merge_identity(None, win), win)
        two = owner.merge_identity(win, mac)
        three = owner.merge_identity(two, fed)
        encoded = admission.canonical(three).decode()
        self.assertEqual(admission.identity_for(encoded, "windows"), win)
        self.assertEqual(admission.identity_for(encoded, "macos-intel"), mac)
        self.assertEqual(admission.identity_for(encoded, "fedora"), fed)

    def test_pilot_stage_enforces_venue_order_and_blocks_external_override(self):
        base = admission.policy()
        windows = dict(base, enabled=True, pilot_venues=["windows"])
        self.assertTrue(admission.eligible(windows, "windows"))
        admission.qualification(windows, "windows")
        mac_early = dict(windows, pilot_venues=["macos-intel"])
        self.assertFalse(admission.eligible(mac_early, "macos-intel"))
        with self.assertRaises(ValueError):
            admission.qualification(mac_early, "macos-intel")
        mac_ok = dict(base, enabled=True, service_roles_qualified=True,
                      publication_qualified=True, qualified_venues=["windows"],
                      pilot_venues=["macos-intel"])
        self.assertTrue(admission.eligible(mac_ok, "macos-intel"))
        admission.qualification(mac_ok, "macos-intel")
        fed_early = dict(mac_ok, pilot_venues=["fedora"])
        self.assertFalse(admission.eligible(fed_early, "fedora"))
        fed_ok = dict(mac_ok, qualified_venues=["windows", "macos-intel"],
                      pilot_venues=["fedora"])
        self.assertTrue(admission.eligible(fed_ok, "fedora"))
        admission.qualification(fed_ok, "fedora")
        self.assertFalse(admission.eligible(dict(windows, enabled=False), "windows"))
        with self.assertRaises(ValueError):
            admission.qualification(dict(windows, pilot_venues=[]), "windows")
