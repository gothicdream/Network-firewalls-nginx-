import json
import unittest
from unittest.mock import patch
from urllib.error import URLError

from netshield.asn import (
    ASNLookupError, ENDPOINT, fetch_prefixes, normalize_asn,
    parse_prefixes, rules_from_asn,
)
from netshield.generator import generate_acl
from netshield.rule import Action, evaluate


def fixture(*prefixes):
    return {
        "status": "ok", "status_code": 200,
        "data": {
            "resource": "64496",
            "prefixes": [{"prefix": p} for p in prefixes],
        },
    }


class TestASN(unittest.TestCase):
    def test_normalization(self):
        for value in (64496, "64496", " as64496 "):
            with self.subTest(value=value):
                self.assertEqual(normalize_asn(value), "AS64496")

    def test_invalid_asn(self):
        for value in (True, 0, -1, 2**32 - 1, 2**32,
                      "ASabc", "AS1&x=2", 1.5, None):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    normalize_asn(value)

    def test_prefixes_and_deduplication(self):
        data = fixture("192.0.2.0/24", "2001:0DB8::/32",
                       "2001:db8::/32", "192.0.2.0/24")
        self.assertEqual(parse_prefixes(data, 64496),
                         ["192.0.2.0/24", "2001:db8::/32"])

    def test_error_status(self):
        data = fixture("192.0.2.0/24")
        data["status"] = "error"
        with self.assertRaises(ASNLookupError):
            parse_prefixes(data, 64496)

    def test_empty_or_missing_prefixes(self):
        for data in (fixture(), {"status": "ok", "status_code": 200}):
            with self.subTest(data=data):
                with self.assertRaises(ASNLookupError):
                    parse_prefixes(data, 64496)

    def test_wrong_resource(self):
        with self.assertRaises(ASNLookupError):
            parse_prefixes(fixture("192.0.2.0/24"), 64497)

    def test_invalid_entry_rejects_entire_result(self):
        for invalid in ("192.0.2.1/24", "bad", None, "0.0.0.0/0", "::/0"):
            with self.subTest(invalid=invalid):
                with self.assertRaises(ASNLookupError):
                    parse_prefixes(fixture("192.0.2.0/24", invalid), 64496)

    @patch("netshield.asn.urlopen")
    def test_fetch_success(self, mock_open):
        mock_open.return_value.__enter__.return_value.read.return_value = (
            json.dumps(fixture("192.0.2.0/24")).encode()
        )
        self.assertEqual(fetch_prefixes(64496), ["192.0.2.0/24"])
        mock_open.assert_called_once_with(ENDPOINT + "?resource=AS64496", timeout=10)

    @patch("netshield.asn.urlopen", side_effect=URLError("offline"))
    def test_network_failure(self, mock_open):
        with self.assertRaises(ASNLookupError):
            fetch_prefixes(64496)

    @patch("netshield.asn.urlopen", side_effect=TimeoutError())
    def test_timeout(self, mock_open):
        with self.assertRaises(ASNLookupError):
            fetch_prefixes(64496)

    @patch("netshield.asn.urlopen")
    def test_invalid_json(self, mock_open):
        mock_open.return_value.__enter__.return_value.read.return_value = b"not json"
        with self.assertRaises(ASNLookupError):
            fetch_prefixes(64496)

    @patch("netshield.asn.MAX_RESPONSE_BYTES", 4)
    @patch("netshield.asn.urlopen")
    def test_size_limit(self, mock_open):
        mock_open.return_value.__enter__.return_value.read.return_value = b"12345"
        with self.assertRaises(ASNLookupError):
            fetch_prefixes(64496)
        mock_open.return_value.__enter__.return_value.read.assert_called_once_with(5)

    @patch("netshield.asn.urlopen")
    def test_invalid_action_prevents_lookup(self, mock_open):
        with self.assertRaises(ValueError):
            rules_from_asn(64496, "allow")
        mock_open.assert_not_called()

    @patch("netshield.asn.urlopen")
    def test_complete_pipeline(self, mock_open):
        mock_open.return_value.__enter__.return_value.read.return_value = (
            json.dumps(fixture("192.0.2.0/24", "2001:db8::/32")).encode()
        )
        rules = rules_from_asn(64496, Action.ALLOW)
        self.assertEqual(generate_acl(rules),
                         "allow 192.0.2.0/24;\nallow 2001:db8::/32;\ndeny all;\n")
        self.assertEqual(evaluate("192.0.2.25", rules).action, Action.ALLOW)
        self.assertEqual(evaluate("2001:db8::25", rules).action, Action.ALLOW)
        self.assertEqual(evaluate("198.51.100.25", rules).action, Action.DENY)


if __name__ == "__main__":
    unittest.main()
