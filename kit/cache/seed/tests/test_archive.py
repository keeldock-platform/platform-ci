"""Authenticated inventory still refuses unsafe tar members before any extraction."""

import hashlib
import io
import tarfile
import tempfile
import unittest
from pathlib import Path

from kit.cache.seed import admission, archive


def manifest(payload=b"registry archive"):
    digest = hashlib.sha256(payload).hexdigest()
    item = dict(path="registry/" + digest + ".crate", bytes=len(payload), sha256=digest,
                checksum=digest, package="fixture", version="1.0.0", features=[],
                registry="crates.io")
    return dict(schema="seed-v1", identity={"venue": "windows"},
                recipe_commitment="c" * 64, files=[item])


def bundle(path, value=None, extra=None):
    payload = b"registry archive"
    value = manifest() if value is None else value
    with tarfile.open(path, "w", format=tarfile.USTAR_FORMAT) as tar:
        members = [("manifest.json", admission.canonical(value)),
                   (value["files"][0]["path"], payload)]
        for name, raw in members:
            member = tarfile.TarInfo(name)
            member.size, member.mode = len(raw), 0o600
            tar.addfile(member, io.BytesIO(raw))
        if extra is not None:
            tar.addfile(extra, io.BytesIO(b"x" * extra.size))


class ArchiveTests(unittest.TestCase):
    def test_inventory_positive_and_unknown_identity_refuse(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "seed.tar"
            bundle(path)
            self.assertEqual(archive.inspect(path, {"venue": "windows"}), manifest())
            with self.assertRaises(ValueError):
                archive.inspect(path, {"venue": "macos-intel"})

    def test_symlink_traversal_duplicate_directory_and_executable_refuse(self):
        for name, kind, mode in (("../escape", tarfile.REGTYPE, 0o600),
                                  ("registry/foreign", tarfile.SYMTYPE, 0o600),
                                  ("manifest.json", tarfile.REGTYPE, 0o600),
                                  ("registry", tarfile.DIRTYPE, 0o600),
                                  ("registry/foreign", tarfile.REGTYPE, 0o700)):
            with self.subTest(name=name, kind=kind), tempfile.TemporaryDirectory() as temporary:
                path = Path(temporary) / "seed.tar"
                member = tarfile.TarInfo(name)
                member.type, member.mode, member.linkname = kind, mode, "/outside"
                bundle(path, extra=member)
                with self.assertRaises(ValueError):
                    archive.inspect(path, {"venue": "windows"})
                self.assertFalse((path.parent / "extracted").exists())

    def test_checksum_unknown_field_and_trailing_payload_refuse(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "seed.tar"
            changed = manifest()
            changed["files"][0]["bytes"] += 1
            bundle(path, changed)
            with self.assertRaises(ValueError):
                archive.inspect(path, {"venue": "windows"})
            changed = dict(manifest(), unexpected=True)
            bundle(path, changed)
            with self.assertRaises(ValueError):
                archive.inspect(path, {"venue": "windows"})
            bundle(path)
            with path.open("ab") as out:
                out.write(b"payload")
            with self.assertRaises(ValueError):
                archive.inspect(path, {"venue": "windows"})
