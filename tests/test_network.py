import unittest

from netshield.network import matches_network


class TestMatchesNetwork(unittest.TestCase):
    def test_ipv4_inside(self):
        self.assertTrue(matches_network("192.168.1.25", "192.168.1.0/24"))

    def test_ipv4_outside(self):
        self.assertFalse(matches_network("192.168.2.25", "192.168.1.0/24"))

    def test_first_and_last_address(self):
        for address in ("192.168.1.0", "192.168.1.255"):
            with self.subTest(address=address):
                self.assertTrue(matches_network(address, "192.168.1.0/24"))

    def test_non_octet_boundary(self):
        self.assertTrue(matches_network("192.168.1.127", "192.168.1.0/25"))
        self.assertFalse(matches_network("192.168.1.128", "192.168.1.0/25"))

    def test_single_ipv4_address(self):
        self.assertTrue(matches_network("192.168.1.25", "192.168.1.25/32"))
        self.assertFalse(matches_network("192.168.1.26", "192.168.1.25/32"))

    def test_all_ipv4_addresses(self):
        self.assertTrue(matches_network("203.0.113.8", "0.0.0.0/0"))

    def test_ipv6(self):
        self.assertTrue(matches_network("2001:db8::25", "2001:db8::/32"))
        self.assertFalse(matches_network("2001:db9::25", "2001:db8::/32"))

    def test_different_ip_versions(self):
        self.assertFalse(matches_network("192.0.2.1", "2001:db8::/32"))
        self.assertFalse(matches_network("2001:db8::1", "0.0.0.0/0"))

    def test_invalid_ip(self):
        with self.assertRaises(ValueError):
            matches_network("999.168.1.25", "192.168.1.0/24")

    def test_invalid_prefix(self):
        with self.assertRaises(ValueError):
            matches_network("192.168.1.25", "192.168.1.0/33")

    def test_host_bits_in_network(self):
        with self.assertRaises(ValueError):
            matches_network("192.168.1.25", "192.168.1.25/24")

    def test_missing_prefix(self):
        with self.assertRaises(ValueError):
            matches_network("192.168.1.25", "192.168.1.25")


if __name__ == "__main__":
    unittest.main()
