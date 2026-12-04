"""Real age/OpenSSH/tar with throwaway keys, including authentication and partial-file refusal."""

import hashlib
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from kit.cache.seed import admission, decrypt_child, transport
from kit.ci.unit_route.bootstrap import owner
from test_archive import bundle, manifest


class TransportTests(unittest.TestCase):
    def test_real_signed_ciphertext_and_tampering(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            capture = owner.Capture(root / "capture")
            capture.seed_age = Path(shutil.which("age"))
            identity = root / "identity"
            capture.run(["age-keygen", "-o", str(identity)], root)
            recipient = capture.run(["age-keygen", "-y", str(identity)], root).decode()
            signing = root / "signing"
            capture.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(signing)], root)
            signers = "seed-producer " + Path(str(signing) + ".pub").read_text()
            tar = root / "original.tar"
            bundle(tar)
            staging = root / "staging"
            from kit.cache.seed import archive
            archive.extract(capture, tar, staging, manifest()["identity"])
            with patch.object(transport, "BUCKETS", (1_000_000,)):
                cipher = transport.encrypt(capture, root, staging, recipient)
            self.assertEqual(cipher.stat().st_size, 1_000_000)
            signature = transport.sign(capture, cipher, signing)
            opaque = root / "opaque"
            opaque.mkdir()
            transport.publish(cipher, signature, opaque)
            entry = dict(ciphertext_bytes=cipher.stat().st_size,
                         ciphertext_sha256=admission.sha256(cipher))
            verified = transport.authenticate(capture, opaque, entry, signers)
            restored = transport.decrypt(capture, root, verified, identity, manifest()["identity"])
            self.assertEqual(restored, manifest())
            with (opaque / "seed.tar.age").open("r+b") as stream:
                stream.seek(-1, 2)
                last = stream.read(1)
                stream.seek(-1, 2)
                stream.write(bytes([last[0] ^ 1]))
            with self.assertRaises(ValueError):
                transport.authenticate(capture, opaque, entry, signers)
            forged = dict(entry, ciphertext_sha256=admission.sha256(opaque / "seed.tar.age"))
            with self.assertRaises(AssertionError):
                transport.authenticate(capture, opaque, forged, signers)
            with self.assertRaises(ValueError):
                decrypt_child.decrypt([str(capture.seed_age), str(identity),
                    str(opaque / "seed.tar.age"), str(root / "partial")])
            self.assertFalse((root / "partial").exists())
