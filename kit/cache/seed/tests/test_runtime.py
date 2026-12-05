"""A genuine empty miss stays cold; ambiguous service failure or unexpected bytes stop."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from kit.cache.seed import admission, fetch, runtime


class RuntimeTests(unittest.TestCase):
    def test_empty_successful_miss_is_cold_but_failure_and_partial_match_refuse(self):
        identity, secret = {"venue": "windows"}, "b" * 64
        entry = dict(epoch=1, generation=2)
        entry["key"] = admission.key(entry, identity, secret)
        entry["identity_commitment"] = entry["key"].rsplit("-", 1)[1]
        secrets = dict(CORE_SEED_IDENTITY=json.dumps(identity), CORE_SEED_KEY_HMAC=secret)
        for outcome, matched, stray, accepted in (("success", "", False, True),
                ("failure", "", False, False), ("", "", False, False),
                ("success", "foreign", False, False), ("success", "", True, False)):
            with self.subTest(outcome=outcome, matched=matched, stray=stray), \
                    tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                (root / "opaque").mkdir()
                if stray:
                    (root / "opaque/seed.tar.age").touch()
                environment = dict(VALIDATION_MACHINE="windows", SEED_CACHE_OUTCOME=outcome,
                                   SEED_MATCHED_KEY=matched)
                with patch.object(runtime, "state", return_value=root), \
                        patch.object(admission, "policy", return_value=dict(enabled=True)), \
                        patch.object(admission, "authorize", return_value=entry), \
                        patch.dict("os.environ", environment, clear=True):
                    if accepted:
                        runtime.restore(Mock(), Mock(directory=root), root, secrets, Mock())
                    else:
                        with self.assertRaises(ValueError):
                            runtime.restore(Mock(), Mock(directory=root), root, secrets, Mock())
                self.assertFalse((root / "binding.json").exists())

    def test_unqualified_seed_does_not_attach_or_change_cargo_home(self):
        with tempfile.TemporaryDirectory() as temporary:
            with patch.object(runtime, "state", return_value=Path(temporary)):
                capture = Mock(environment={})
                self.assertFalse(runtime.attach(capture, Path(temporary),
                                                Path(temporary), "windows"))
                self.assertEqual(capture.environment, {})

    def test_source_free_recipe_refuses_private_or_unlisted_dependency(self):
        recipe = dict(identity={}, packages=[], lock='version = 4\n\n[[package]]\n'
            'name = "fixture"\nversion = "1.0.0"\nsource = "git+https://example.com/repo"\n')
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaises(ValueError):
                fetch.prepare(recipe, Path(temporary))
            self.assertFalse((Path(temporary) / "recipe").exists())
