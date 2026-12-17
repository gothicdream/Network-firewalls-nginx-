import json
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from netshield.rule import Action, Rule
from netshield.web import (
    DEFAULT_APP_DIR,
    compile_policy_payload,
    evaluate_ip_payload,
    fetch_asn_payload,
    make_handler,
)


class TestWebHelpers(unittest.TestCase):
    def test_compile_policy_detects_shadow(self):
        result = compile_policy_payload(
            {
                "default": "deny",
                "rules": [
                    {"cidr": "192.0.2.0/24", "action": "deny"},
                    {"cidr": "192.0.2.25/32", "action": "allow"},
                ],
            }
        )
        self.assertEqual(len(result["shadows"]), 1)
        self.assertEqual(result["shadows"][0]["index"], 1)
        self.assertEqual(
            result["acl"],
            "deny 192.0.2.0/24;\nallow 192.0.2.25/32;\ndeny all;\n",
        )

    def test_evaluate_ip_payload_matched_index(self):
        result = evaluate_ip_payload(
            {
                "ip": "192.0.2.25",
                "default": "deny",
                "rules": [
                    {"cidr": "192.0.2.25/32", "action": "allow"},
                    {"cidr": "192.0.2.0/24", "action": "deny"},
                ],
            }
        )
        self.assertEqual(result["action"], "allow")
        self.assertEqual(result["matched_index"], 0)
        self.assertEqual(result["matched_rule"]["cidr"], "192.0.2.25/32")

    def test_fetch_asn_payload(self):
        with patch(
            "netshield.web.rules_from_asn",
            return_value=[Rule("192.0.2.0/24", Action.ALLOW)],
        ):
            result = fetch_asn_payload({"asn": "64496", "action": "allow"})
        self.assertEqual(result["asn"], "AS64496")
        self.assertEqual(result["rules"], [{"cidr": "192.0.2.0/24", "action": "allow"}])


class TestWebServer(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.policy_path = Path(self.tmp.name) / "policy.json"
        self.policy_path.write_text(
            json.dumps(
                {
                    "default": "deny",
                    "rules": [{"cidr": "127.0.0.1/32", "action": "allow"}],
                }
            ),
            encoding="utf-8",
        )
        handler = make_handler(DEFAULT_APP_DIR, self.policy_path)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def test_index_and_api_roundtrip(self):
        with urlopen(f"http://127.0.0.1:{self.port}/") as resp:
            self.assertEqual(resp.status, 200)
            html = resp.read().decode("utf-8")
            self.assertIn("netshield", html.lower())

        with urlopen(f"http://127.0.0.1:{self.port}/api/policy") as resp:
            data = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(data["rules"], [{"cidr": "127.0.0.1/32", "action": "allow"}])

        req = Request(
            f"http://127.0.0.1:{self.port}/api/eval",
            data=json.dumps(
                {
                    "ip": "127.0.0.1",
                    "default": "deny",
                    "rules": [{"cidr": "127.0.0.1/32", "action": "allow"}],
                }
            ).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urlopen(req) as resp:
            ev = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(ev["action"], "allow")
            self.assertEqual(ev["matched_index"], 0)

        bad_req = Request(
            f"http://127.0.0.1:{self.port}/api/compile",
            data=json.dumps(
                {"default": "deny", "rules": [{"cidr": "not-a-cidr", "action": "allow"}]}
            ).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(HTTPError) as ctx:
            urlopen(bad_req)
        self.assertEqual(ctx.exception.code, 400)
