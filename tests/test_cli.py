import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from netshield.cli import main


class TestCLI(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.policy_path = Path(self.tmp.name) / "policy.json"
        self.policy_path.write_text(
            json.dumps(
                {
                    "default": "deny",
                    "rules": [
                        {"cidr": "192.0.2.25/32", "action": "allow"},
                        {"cidr": "192.0.2.0/24", "action": "deny"},
                    ],
                }
            ),
            encoding="utf-8",
        )

    def tearDown(self):
        self.tmp.cleanup()

    def test_generate_stdout(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["generate", "--policy", str(self.policy_path)])
        self.assertEqual(code, 0)
        self.assertEqual(
            out.getvalue(),
            "allow 192.0.2.25/32;\ndeny 192.0.2.0/24;\ndeny all;\n",
        )

    def test_generate_output_file_and_shadow_warning(self):
        shadow_policy = Path(self.tmp.name) / "shadow.json"
        shadow_policy.write_text(
            json.dumps(
                {
                    "default": "deny",
                    "rules": [
                        {"cidr": "192.0.2.0/24", "action": "deny"},
                        {"cidr": "192.0.2.25/32", "action": "allow"},
                    ],
                }
            ),
            encoding="utf-8",
        )
        out_file = Path(self.tmp.name) / "acl.conf"
        err = io.StringIO()
        with redirect_stderr(err):
            code = main(
                [
                    "generate",
                    "--policy",
                    str(shadow_policy),
                    "--output",
                    str(out_file),
                    "--check-shadows",
                ]
            )
        self.assertEqual(code, 0)
        self.assertIn("WARNING: rule #2", err.getvalue())
        self.assertTrue(out_file.exists())

    def test_eval_allow_and_deny(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["eval", "192.0.2.25", "--policy", str(self.policy_path), "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out.getvalue())["action"], "allow")

        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["eval", "192.0.2.50", "--policy", str(self.policy_path), "--json"])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out.getvalue())["action"], "deny")

    def test_asn_subcommand(self):
        out = io.StringIO()
        with patch("netshield.cli.fetch_prefixes", return_value=["192.0.2.0/24"]):
            with redirect_stdout(out):
                code = main(["asn", "64496", "--json"])
        self.assertEqual(code, 0)
        self.assertEqual(
            json.loads(out.getvalue()),
            {"asn": "AS64496", "prefixes": ["192.0.2.0/24"]},
        )
