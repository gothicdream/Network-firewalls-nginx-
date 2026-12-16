import unittest
from dataclasses import FrozenInstanceError
from ipaddress import ip_network

from rule import Action, Rule, Decision, evaluate


class TestRule(unittest.TestCase):

    def test_parsed_network(self):
        rule = Rule("192.168.1.0/24", Action.ALLOW)

        self.assertEqual(
            rule.network,
            ip_network("192.168.1.0/24")
        )

    def test_invalid_network(self):

        invalid_networks = (
            "192.168.1.25/24",
            "192.168.1.0/33",
            "192.168.1.0"
        )

        for cidr in invalid_networks:

            with self.subTest(cidr=cidr):

                with self.assertRaises(ValueError):
                    Rule(cidr, Action.DENY)

    def test_invalid_action(self):

        with self.assertRaises(ValueError):
            Rule("192.168.1.0/24", "accept")

    def test_rule_immutable(self):

        rule = Rule("192.168.1.0/24", Action.DENY)

        with self.assertRaises(FrozenInstanceError):
            rule.action = Action.ALLOW


class TestEvaluate(unittest.TestCase):

    def setUp(self):

        self.allow_host = Rule(
            "192.168.1.25/32", Action.ALLOW
        )

        self.deny_subnet = Rule(
            "192.168.1.0/24", Action.DENY
        )

        self.allow_private = Rule(
            "10.0.0.0/8", Action.ALLOW
        )

        self.rules = [
            self.allow_host,
            self.deny_subnet,
            self.allow_private
        ]

    def test_first_match_allows(self):

        decision = evaluate(
            "192.168.1.25", self.rules
        )

        self.assertEqual(
            decision,
            Decision(Action.ALLOW, self.allow_host)
        )

    def test_reverse_order_denies(self):

        decision = evaluate(
            "192.168.1.25",
            list(reversed(self.rules))
        )

        self.assertEqual(
            decision,
            Decision(Action.DENY, self.deny_subnet)
        )

    def test_second_rule_matches(self):

        decision = evaluate(
            "192.168.1.50", self.rules
        )

        self.assertEqual(
            decision,
            Decision(Action.DENY, self.deny_subnet)
        )

    def test_third_rule_matches(self):

        decision = evaluate(
            "10.20.30.40", self.rules
        )

        self.assertEqual(
            decision,
            Decision(Action.ALLOW, self.allow_private)
        )

    def test_default_deny(self):

        self.assertEqual(
            evaluate("203.0.113.5", self.rules),
            Decision(Action.DENY, None)
        )

    def test_default_allow(self):

        self.assertEqual(
            evaluate(
                "203.0.113.5",
                self.rules,
                default=Action.ALLOW
            ),
            Decision(Action.ALLOW, None)
        )

    def test_empty_rules(self):

        self.assertEqual(
            evaluate("192.0.2.1", []),
            Decision(Action.DENY, None)
        )

    def test_invalid_ip_even_with_empty_rules(self):

        for rules in ([], self.rules):

            with self.subTest(rules=rules):

                with self.assertRaises(ValueError):
                    evaluate("999.1.1.1", rules)

    def test_invalid_default_even_when_rule_matches(self):

        with self.assertRaises(ValueError):

            evaluate(
                "192.168.1.25",
                self.rules,
                default="allow"
            )

    def test_ipv6_matching(self):

        rule = Rule("2001:db8::/32", Action.ALLOW)

        self.assertEqual(
            evaluate("2001:db8::25", [rule]),
            Decision(Action.ALLOW, rule)
        )

    def test_mixed_ip_versions(self):

        rule_v4 = Rule("0.0.0.0/0", Action.DENY)
        rule_v6 = Rule("2001:db8::/32", Action.ALLOW)

        self.assertEqual(
            evaluate(
                "2001:db8::25",
                [rule_v4, rule_v6]
            ),
            Decision(Action.ALLOW, rule_v6)
        )

        self.assertEqual(
            evaluate("192.0.2.1", [rule_v6]),
            Decision(Action.DENY, None)
        )

    def test_catch_all_shadows_specific_rule(self):

        catch_all = Rule("0.0.0.0/0", Action.DENY)

        self.assertEqual(
            evaluate(
                "192.168.1.25",
                [catch_all, self.allow_host]
            ),
            Decision(Action.DENY, catch_all)
        )


if __name__ == "__main__":
    unittest.main()