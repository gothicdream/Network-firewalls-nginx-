import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from generator import generate_acl
from rule import Action, Rule


class TestGenerateACL(unittest.TestCase):

    def test_single_rule(self):

        rules = [Rule("192.0.2.0/24", Action.ALLOW)]

        self.assertEqual(
            generate_acl(rules),
            "allow 192.0.2.0/24;\ndeny all;\n"
        )

    def test_order_preserved(self):

        rules = [
            Rule("192.0.2.25/32", Action.ALLOW),
            Rule("192.0.2.0/24", Action.DENY)
        ]

        self.assertEqual(
            generate_acl(rules),
            "allow 192.0.2.25/32;\n"
            "deny 192.0.2.0/24;\ndeny all;\n"
        )

        self.assertEqual(
            generate_acl(rules[::-1]),
            "deny 192.0.2.0/24;\n"
            "allow 192.0.2.25/32;\ndeny all;\n"
        )

    def test_default_allow(self):

        rules = [Rule("192.0.2.0/24", Action.DENY)]

        self.assertEqual(
            generate_acl(rules, default=Action.ALLOW),
            "deny 192.0.2.0/24;\nallow all;\n"
        )

    def test_empty_policy(self):

        self.assertEqual(
            generate_acl([]),
            "deny all;\n"
        )

        self.assertEqual(
            generate_acl([], default=Action.ALLOW),
            "allow all;\n"
        )

    def test_ipv6_and_canonical_format(self):

        rules = [
            Rule("2001:0DB8:0000:0000::/64", Action.ALLOW),
            Rule("192.0.2.0/255.255.255.0", Action.DENY)
        ]

        self.assertEqual(
            generate_acl(rules),
            "allow 2001:db8::/64;\n"
            "deny 192.0.2.0/24;\ndeny all;\n"
        )

    def test_invalid_default(self):

        with self.assertRaises(ValueError):
            generate_acl([], default="allow")

    def test_invalid_rule(self):

        with self.assertRaises(TypeError):
            generate_acl(["not a rule"])

    def test_unordered_input(self):

        with self.assertRaises(TypeError):
            generate_acl({
                Rule("192.0.2.0/24", Action.ALLOW)
            })

    def test_text_is_not_rule_sequence(self):

        with self.assertRaises(TypeError):
            generate_acl("")

    def test_scoped_ipv6_rejected(self):

        with self.assertRaises(ValueError):
            Rule("fe80::%eth0/64", Action.ALLOW)

    def test_malformed_cidr_rejected(self):

        with self.assertRaises(ValueError):
            Rule("192.0.2.0/24;", Action.ALLOW)

    def test_deterministic_output(self):

        rules = (
            Rule("192.0.2.0/24", Action.ALLOW),
        )

        self.assertEqual(
            generate_acl(rules),
            generate_acl(rules)
        )


class TestNginxSyntax(unittest.TestCase):

    @unittest.skipUnless(
        shutil.which("nginx"),
        "NGINX not installed"
    )
    def test_generated_acl_is_valid_nginx(self):

        rules = [
            Rule("192.0.2.25/32", Action.ALLOW),
            Rule("192.0.2.0/24", Action.DENY),
            Rule("2001:db8::/32", Action.ALLOW)
        ]

        with tempfile.TemporaryDirectory() as directory:

            path = Path(directory)

            (path / "acl.conf").write_text(
                generate_acl(rules),
                encoding="utf-8"
            )

            (path / "nginx.conf").write_text(
                "error_log stderr;\n"
                "pid nginx.pid;\n"
                "events {}\n"
                "http {\n"
                "    access_log off;\n"
                "    server {\n"
                "        listen 127.0.0.1:18080;\n"
                "        location / { include acl.conf; }\n"
                "    }\n"
                "}\n",
                encoding="utf-8"
            )

            result = subprocess.run(
                [
                    shutil.which("nginx"),
                    "-t",
                    "-e", "stderr",
                    "-p", str(path) + "/",
                    "-c", "nginx.conf"
                ],
                capture_output=True,
                text=True,
                timeout=10
            )

            self.assertEqual(
                result.returncode,
                0,
                result.stderr
            )


if __name__ == "__main__":
    unittest.main()