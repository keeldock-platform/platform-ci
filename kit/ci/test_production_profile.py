import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import production_profile as profile


class ProfileTests(unittest.TestCase):
    def test_ambiguous_or_missing_scope_refuses(self):
        with self.assertRaises(AssertionError):
            profile.one([])
        with self.assertRaises(AssertionError):
            profile.one([1, 2])

    def test_private_package_paths_are_discovered_and_not_echoed(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for path, name, scripts in (("packages/a", "@fixture/ui-kit", {}),
                                         ("runtime/packages/b", "@fixture/host-ui", {}),
                                         ("runtime/apps/c", "@fixture/shell", {"test:foundation": "fixture"})):
                directory = root / path
                directory.mkdir(parents=True)
                (directory / "package.json").write_text(json.dumps({"name": name, "scripts": scripts}))
            self.assertEqual(set(profile.node_scopes(root)), {"kit", "host", "shell"})

    def test_missing_nonzero_test_result_refuses(self):
        for text in (b"Tests 0 passed", b"Tests 8 skipped", b"no tests", b"test result: ok. 0 passed"):
            with self.assertRaises(AssertionError):
                profile.nonzero_suite(text)
        profile.nonzero_suite(b"Tests  17 passed | 2 skipped")
        profile.rust_nonzero(b"test result: ok. 3 passed; 0 failed")
        with self.assertRaises(AssertionError):
            profile.rust_nonzero(b"test result: ok. 0 passed")


if __name__ == "__main__":
    unittest.main()
