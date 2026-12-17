import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from netshield.policy import load_policy, parse_action
from netshield.rule import Action, Rule, find_shadowed_rules


class TestPolicy(unittest.TestCase):
    def test_load_static_policy(self):
        payload = {
            "default": "deny",
            "rules": [
                {"cidr": "192.0.2.25/32", "action": "allow"},
                {"cidr": "192.0.2.0/24", "action": "deny"},
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "policy.json"
            path.write_text(json.dumps(payload), encoding="utf-8")
            policy = load_policy(path)

        self.assertEqual(policy.default, Action.DENY)
        self.assertEqual(
            policy.rules,
            [
                Rule("192.0.2.25/32", Action.ALLOW),
                Rule("192.0.2.0/24", Action.DENY),
            ],
        )

    def test_load_policy_with_asn(self):
        payload = {
            "default": "allow",
            "rules": [
                {"asn": "AS64496", "action": "deny"},
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "policy.json"
            path.write_text(json.dumps(payload), encoding="utf-8")
            with patch(
                "netshield.policy.rules_from_asn",
                return_value=[Rule("192.0.2.0/24", Action.DENY)],
            ) as mock_asn:
                policy = load_policy(path)

        mock_asn.assert_called_once_with("AS64496", Action.DENY)
        self.assertEqual(policy.default, Action.ALLOW)
        self.assertEqual(policy.rules, [Rule("192.0.2.0/24", Action.DENY)])

    def test_invalid_policy_rejected(self):
        bad_payloads = [
            [],
            {"default": "maybe", "rules": []},
            {"rules": "not-a-list"},
            {"rules": [{"cidr": "192.0.2.0/24"}]},
            {"rules": [{"cidr": "192.0.2.0/24", "asn": "AS64496", "action": "allow"}]},
            {"rules": [{"action": "allow"}]},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.json"
            for idx, payload in enumerate(bad_payloads):
                with self.subTest(case=idx):
                    path.write_text(json.dumps(payload), encoding="utf-8")
                    with self.assertRaises(ValueError):
                        load_policy(path)

    def test_parse_action(self):
        self.assertEqual(parse_action("ALLOW"), Action.ALLOW)
        self.assertEqual(parse_action(" deny "), Action.DENY)
        with self.assertRaises(ValueError):
            parse_action("reject")


class TestShadowDetection(unittest.TestCase):
    def test_detects_shadowed_rule(self):
        rules = [
            Rule("192.0.2.0/24", Action.DENY),
            Rule("192.0.2.25/32", Action.ALLOW),
            Rule("2001:db8::/32", Action.ALLOW),
        ]
        shadowed = find_shadowed_rules(rules)
        self.assertEqual(len(shadowed), 1)
        self.assertEqual(shadowed[0].index, 1)
        self.assertEqual(shadowed[0].shadowed_by_index, 0)

    def test_specific_before_broad_is_not_shadowed(self):
        rules = [
            Rule("192.0.2.25/32", Action.ALLOW),
            Rule("192.0.2.0/24", Action.DENY),
        ]
        self.assertEqual(find_shadowed_rules(rules), [])
