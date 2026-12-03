"""Caller-owned environment and separate credential slot refusal contracts."""

import unittest

from kit.ci.callers.authority import credential_slots, environment


class AuthorityTests(unittest.TestCase):
    def test_caller_environment_precedes_reusable_default(self):
        self.assertEqual(environment("sample-read", "default-read"), "sample-read")
        self.assertEqual(environment(None, "default-read"), "default-read")

    def test_explicit_empty_caller_environment_refuses(self):
        for caller in ("", " ", "../sample", 1, "sample\n"):
            with self.subTest(caller=caller), self.assertRaises(ValueError):
                environment(caller, "default-read")
        with self.assertRaises(ValueError):
            environment(None, "")

    def test_separate_named_source_credentials(self):
        credential_slots({"sample-a": "SOURCE_READ_01", "sample-b": "SOURCE_READ_02"},
                         frozenset(("SOURCE_READ_01", "SOURCE_READ_02")))

    def test_missing_reused_inherited_or_unscoped_credentials_refuse(self):
        for sources in ({}, {"sample": "inherit"}, {"sample": "GITHUB_TOKEN"},
                        {"sample": "SOURCE_READ_33"}, {"sample": "SOURCE_READ_02"},
                        {"sample-a": "SOURCE_READ_01", "sample-b": "SOURCE_READ_01"}):
            with self.subTest(sources=sources), self.assertRaises(ValueError):
                credential_slots(sources, frozenset(("SOURCE_READ_01",)))


if __name__ == "__main__":
    unittest.main()
