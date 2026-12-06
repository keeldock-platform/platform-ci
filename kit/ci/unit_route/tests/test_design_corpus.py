"""Tests for private design-contract plans + corpus provisioning on web-linux."""

import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from kit.ci.unit_route import design_corpus, ui_evidence


class _FakeCapture:
    def __init__(self, commit):
        self.commit = commit
        self.environment = {}
        self.commands = []

    def run(self, argv, cwd, **kwargs):
        self.commands.append((list(argv), Path(cwd)))
        if argv == ["git", "rev-parse", "HEAD"]:
            return (self.commit + "\n").encode()
        return b""


class _FakeResponse:
    def __init__(self, payload):
        self._buf = io.BytesIO(payload)

    def read(self, size=-1):
        return self._buf.read(size)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class _FakeOpener:
    def __init__(self, payload):
        self.payload = payload
        self.requests = []

    def open(self, req, timeout=300):
        self.requests.append(req)
        return _FakeResponse(self.payload)


def _tar_gz_bytes(entries):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in entries:
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


class DesignCorpusTests(unittest.TestCase):
    def test_take_pops_and_hides_secrets(self):
        env = {
            design_corpus.TOKEN_KEY: "tok",
            design_corpus.CONFIG_KEY: "{}",
            "OTHER": "keep",
        }
        taken = design_corpus.take(env)
        self.assertEqual(taken, {design_corpus.TOKEN_KEY: "tok", design_corpus.CONFIG_KEY: "{}"})
        self.assertEqual(env, {"OTHER": "keep"})
        self.assertEqual(design_corpus.take({}), {})

    def test_provision_verifies_hash_and_sets_env(self):
        commit = "2" * 40
        corpus_dir = "v59-abc123"
        archive = _tar_gz_bytes([(f"{corpus_dir}/phase/frame.png", b"png")])
        sha = hashlib.sha256(archive).hexdigest()
        cfg = json.dumps({
            "repository": "owner/private-plans",
            "commit": commit,
            "asset_id": 42,
            "asset_sha256": sha,
            "asset_size": len(archive),
            "corpus_dir": corpus_dir,
        })
        with tempfile.TemporaryDirectory() as td:
            state = Path(td)
            capture = _FakeCapture(commit)
            opener = _FakeOpener(archive)
            with patch.object(design_corpus.urllib.request, "build_opener", return_value=opener):
                root = design_corpus.provision(capture, state, {
                    design_corpus.TOKEN_KEY: "secret-tok",
                    design_corpus.CONFIG_KEY: cfg,
                })
            self.assertEqual(root, state / "private" / "design-contract")
            self.assertFalse((root / "askpass.sh").exists())
            self.assertFalse((root / "askpass.token").exists())
            self.assertFalse((root / "corpus.tar.gz").exists())
            self.assertTrue((root / "cache" / corpus_dir / "phase" / "frame.png").is_file())
            self.assertEqual(
                capture.environment["DESIGN_CONTRACT_PLANS_REPOSITORY"],
                str(root / "plans"),
            )
            self.assertEqual(
                capture.environment["DESIGN_CONTRACT_CACHE_ROOT"],
                str(root / "cache"),
            )
            self.assertEqual(
                capture.environment["DESIGN_CONTRACT_CORPUS"],
                str(root / "cache" / corpus_dir),
            )
            self.assertNotIn("GIT_ASKPASS", capture.environment)
            self.assertEqual(opener.requests[0].get_header("Authorization"), "Bearer secret-tok")

    def test_provision_rejects_bad_hash_and_path_traversal(self):
        commit = "a" * 40
        good = _tar_gz_bytes([("v59-ok/a.png", b"1")])
        bad_cfg = json.dumps({
            "repository": "owner/plans",
            "commit": commit,
            "asset_id": 1,
            "asset_sha256": "0" * 64,
            "asset_size": len(good),
            "corpus_dir": "v59-ok",
        })
        with tempfile.TemporaryDirectory() as td:
            capture = _FakeCapture(commit)
            with patch.object(design_corpus.urllib.request, "build_opener",
                              return_value=_FakeOpener(good)):
                with self.assertRaisesRegex(ValueError, "unit-design-corpus"):
                    design_corpus.provision(capture, Path(td), {
                        design_corpus.TOKEN_KEY: "t",
                        design_corpus.CONFIG_KEY: bad_cfg,
                    })
        traversal = _tar_gz_bytes([("../escape.png", b"1")])
        trav_cfg = json.dumps({
            "repository": "owner/plans",
            "commit": commit,
            "asset_id": 1,
            "asset_sha256": hashlib.sha256(traversal).hexdigest(),
            "asset_size": len(traversal),
            "corpus_dir": "v59-ok",
        })
        with tempfile.TemporaryDirectory() as td:
            capture = _FakeCapture(commit)
            with patch.object(design_corpus.urllib.request, "build_opener",
                              return_value=_FakeOpener(traversal)):
                with self.assertRaisesRegex(ValueError, "unit-design-corpus"):
                    design_corpus.provision(capture, Path(td), {
                        design_corpus.TOKEN_KEY: "t",
                        design_corpus.CONFIG_KEY: trav_cfg,
                    })

    def test_extract_corpus_skips_appledouble_metadata_and_keeps_corpus_clean(self):
        archive_bytes = _tar_gz_bytes([
            ("._v59-ok", b"appledouble"),
            ("v59-ok/._frame.png", b"appledouble"),
            ("v59-ok/frame.png", b"\x89PNG\r\n\x1a\n"),
        ])
        with tempfile.TemporaryDirectory() as td:
            archive = Path(td) / "corpus.tar.gz"
            archive.write_bytes(archive_bytes)
            cache = Path(td) / "cache"
            design_corpus._extract_corpus(archive, cache, "v59-ok")
            self.assertTrue((cache / "v59-ok/frame.png").is_file())
            self.assertFalse((cache / "._v59-ok").exists())
            self.assertFalse((cache / "v59-ok/._frame.png").exists())

    def test_coverage_argv_uses_plugin_system_subdir_when_present(self):
        with tempfile.TemporaryDirectory() as td:
            plans = Path(td)
            (plans / "PluginSystem").mkdir()
            argv = ui_evidence._coverage_argv(
                "node", Path("cov"), Path("/tmp/out"),
                {"DESIGN_CONTRACT_PLANS_REPOSITORY": str(plans)},
            )
            self.assertEqual(argv[-2:], ["--plans", str(plans / "PluginSystem")])

    def test_real_capture_allows_design_contract_vars_only_inside_state(self):
        import sys
        from kit.ci import three_platform
        with tempfile.TemporaryDirectory() as td:
            state = Path(td).resolve()
            cap = three_platform.Capture(state / "capture")
            dc = state / "private/design-contract"
            for sub in ("plans", "cache", "cache/v59"):
                (dc / sub).mkdir(parents=True, exist_ok=True)
            cap.environment.update(
                DESIGN_CONTRACT_PLANS_REPOSITORY=str(dc / "plans"),
                DESIGN_CONTRACT_CACHE_ROOT=str(dc / "cache"),
                DESIGN_CONTRACT_CORPUS=str(dc / "cache/v59"),
            )
            cap.run([sys.executable, "-c", "pass"], state)
            cap.environment["DESIGN_CONTRACT_CORPUS"] = str(state.parent)
            with self.assertRaises(AssertionError):
                cap.run([sys.executable, "-c", "pass"], state)


if __name__ == "__main__":
    unittest.main()
