#!/usr/bin/env python3
"""
Tests for the scanner backend's pure logic.

    python3 tests/scanner-test.py

Nothing here touches the network.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts"))

import ipscan  # noqa: E402


class TestPorts(unittest.TestCase):
    def test_list(self):
        self.assertEqual(ipscan.parse_ports("22,80,443"), [22, 80, 443])

    def test_range(self):
        self.assertEqual(ipscan.parse_ports("80-83"), [80, 81, 82, 83])

    def test_mixed_and_deduplicated(self):
        self.assertEqual(ipscan.parse_ports("80-82,443,80"), [80, 81, 82, 443])

    def test_whitespace_tolerated(self):
        self.assertEqual(ipscan.parse_ports(" 22 , 80 "), [22, 80])

    def test_empty(self):
        self.assertEqual(ipscan.parse_ports(""), [])

    def test_rejects_non_numeric(self):
        self.assertRaises(ValueError, ipscan.parse_ports, "http")

    def test_rejects_backwards_range(self):
        self.assertRaises(ValueError, ipscan.parse_ports, "90-80")

    def test_rejects_out_of_bounds(self):
        self.assertRaises(ValueError, ipscan.parse_ports, "0")
        self.assertRaises(ValueError, ipscan.parse_ports, "65536")

    def test_enforces_port_ceiling(self):
        self.assertRaises(ValueError, ipscan.parse_ports, "1-1024")


class TestRange(unittest.TestCase):
    def test_slash_24(self):
        self.assertEqual(len(ipscan.expand_range("192.168.1.1", "192.168.1.254")), 254)

    def test_single_address(self):
        self.assertEqual(ipscan.expand_range("10.0.0.5", "10.0.0.5"), ["10.0.0.5"])

    def test_ordering_preserved(self):
        hosts = ipscan.expand_range("192.168.1.8", "192.168.1.11")
        self.assertEqual(hosts, ["192.168.1.8", "192.168.1.9",
                                 "192.168.1.10", "192.168.1.11"])

    def test_rejects_reversed(self):
        self.assertRaises(ValueError, ipscan.expand_range, "192.168.1.9", "192.168.1.1")

    def test_rejects_malformed(self):
        self.assertRaises(ValueError, ipscan.expand_range, "192.168.1", "192.168.1.5")
        self.assertRaises(ValueError, ipscan.expand_range, "999.1.1.1", "999.1.1.2")

    def test_enforces_host_ceiling(self):
        self.assertRaises(ValueError, ipscan.expand_range, "10.0.0.0", "10.0.99.255")


class TestLatency(unittest.TestCase):
    def test_dialects(self):
        cases = [
            ("64 bytes from 192.168.1.1: icmp_seq=1 ttl=64 time=1.23 ms", "1.23"),
            ("64 bytes from 10.0.0.1: seq=1 ttl=64 time=12 ms", "12"),
            ("64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time<1 ms", "1"),
        ]
        for line, expected in cases:
            match = ipscan.LATENCY.search(line)
            self.assertIsNotNone(match, line)
            self.assertEqual(match.group(1), expected)

    def test_no_match_on_unreachable(self):
        self.assertIsNone(
            ipscan.LATENCY.search("From 192.168.1.9 icmp_seq=1 Destination Host Unreachable"))


class TestMacPattern(unittest.TestCase):
    def test_accepts_valid(self):
        self.assertTrue(ipscan.MAC_RE.match("a4:5e:60:c1:22:9f"))
        self.assertTrue(ipscan.MAC_RE.match("A4:5E:60:C1:22:9F"))

    def test_rejects_invalid(self):
        for bad in ["incomplete", "a4:5e:60:c1:22", "a4-5e-60-c1-22-9f", ""]:
            self.assertFalse(ipscan.MAC_RE.match(bad), bad)


class TestCeilings(unittest.TestCase):
    def test_documented_limits_are_sane(self):
        self.assertGreaterEqual(ipscan.MAX_HOSTS, 254)      # at least a /24
        self.assertLessEqual(ipscan.MAX_PORTS, 1024)
        self.assertLessEqual(ipscan.MAX_HOSTS * 1, ipscan.MAX_PROBES)


if __name__ == "__main__":
    unittest.main(verbosity=2)
