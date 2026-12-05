"""A foreign rerun actor cannot reuse the original dispatch actor's acquisition authority."""

import unittest
from unittest.mock import patch

from kit.ci.unit_route import bootstrap


class AuthorityTests(unittest.TestCase):
    def test_original_and_triggering_actor_must_both_match_review(self):
        for actor, trigger, allowed in (("operator", "operator", True),
                ("operator", "foreign", False), ("foreign", "operator", False),
                ("operator", "", False)):
            with self.subTest(actor=actor, trigger=trigger):
                environment = dict(GITHUB_ACTOR=actor, GITHUB_TRIGGERING_ACTOR=trigger,
                                   REVIEWED_ACTOR="operator")
                with patch.object(bootstrap.owner, "take_authority", return_value={}):
                    if allowed:
                        current = bootstrap.authority(environment)
                        self.assertEqual(current["GITHUB_TRIGGERING_ACTOR"], "operator")
                    else:
                        with self.assertRaises(ValueError):
                            bootstrap.authority(environment)
