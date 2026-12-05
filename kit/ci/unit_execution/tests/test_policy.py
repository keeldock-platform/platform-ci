"""Command boundary refuses path escapes and manifest capability requests."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from kit.ci.unit_execution.policy import command


class PolicyTests(unittest.TestCase):
    def test_exact_argv_is_never_interpolated(self):
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            argv = ["node", "test.mjs", "$(false)", "; exit 9"]
            self.assertEqual(command(root, dict(cwd=".", argv=argv)), (argv, root, None))

    def test_escape_absolute_windows_and_symlink_cwd_refuse(self):
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            (root / "link").symlink_to(root, target_is_directory=True)
            for cwd in ("../outside", "/tmp", "C:/outside", "a\\b", "link", "missing"):
                with self.subTest(cwd=cwd), self.assertRaises(ValueError):
                    command(root, dict(cwd=cwd, argv=["node", "test.mjs"]))

    def test_unknown_command_capabilities_and_unbounded_arguments_refuse(self):
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            baseline = dict(cwd=".", argv=["node", "test.mjs"])
            for field in ("runner", "environment", "secrets", "network", "privileged", "release"):
                with self.subTest(field=field), self.assertRaises(ValueError):
                    command(root, dict(baseline, **{field: True}))
            for argv in ("node test.mjs", [], [""], ["a\x00b"], ["node"] * 257):
                with self.assertRaises(ValueError):
                    command(root, dict(baseline, argv=argv))
            for seconds in (0, -1, True, 21601, "30"):
                with self.assertRaises(ValueError):
                    command(root, dict(baseline, timeout_seconds=seconds))


if __name__ == "__main__":
    unittest.main()
