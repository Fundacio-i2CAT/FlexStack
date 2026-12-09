"""
Non-IP Type header of the C-V2X link layer (3GPP TS 24.334 11.5, TS 24.386 7.1,
ETSI TS 103 836-4-3 6.1 / 6.2).

Mirrors the RustFlexstack tests in link_layer::packet_consts.
"""
import unittest

from flexstack.linklayer.non_ip import NON_IP_TYPE_ETSI_ITS, add_non_ip_type, strip_non_ip_type


class TestNonIpType(unittest.TestCase):
    """The ETSI-ITS Non-IP Type header added on TX and checked on RX."""

    def test_etsi_its_message_family(self):
        """Type 3 is prepended to the GN packet."""
        self.assertEqual(NON_IP_TYPE_ETSI_ITS, 3)
        self.assertEqual(add_non_ip_type(b"\x11\x00"), b"\x03\x11\x00")

    def test_only_etsi_its_sdus_reach_geonetworking(self):
        """Other message families and empty SDUs are not delivered."""
        self.assertEqual(strip_non_ip_type(b"\x03\x11\x00\x1a"), b"\x11\x00\x1a")
        self.assertIsNone(strip_non_ip_type(b"\x01\x11\x00"), "IEEE 1609 (WSMP)")
        self.assertIsNone(strip_non_ip_type(b"\x02\x11\x00"), "ISO")
        self.assertIsNone(strip_non_ip_type(b"\x03"), "no packet")
        self.assertIsNone(strip_non_ip_type(b""))

    def test_round_trip(self):
        """Strip undoes add."""
        packet = bytes(range(40))
        self.assertEqual(strip_non_ip_type(add_non_ip_type(packet)), packet)


if __name__ == "__main__":
    unittest.main()
