"""
C-V2X transmit flows (flexstack.linklayer.cv2x_flow) and their use by
PythonCV2XLinkLayer: CAMs on the SPS flow, every other packet on the event
flow, priority PPPP = TC ID + 1 (ETSI TS 103 836-4-3 Table 3) as the IPv6
Traffic Class, and the SPS reservation of the largest CAM.

Mirrors the RustFlexstack tests in link_layer::cv2x_flow.
"""
import sys
import types
import unittest
from unittest.mock import patch

from flexstack.facilities.ca_basic_service.cam_transmission_management import (
    P_CAM_TRAFFIC_CLASS_ID,
)
from flexstack.linklayer.cv2x_flow import (
    BTP_PORT_CAM,
    CAM_SPS_RESERVED_BYTES,
    CAM_TRAFFIC_CLASS_ID,
    Cv2xFlow,
    Cv2xSpsConfig,
    GnTxInfo,
    default_flow,
    gn_tx_info,
    ipv6_traffic_class,
    pppp,
    telux_priority,
    tx_decision,
)
from flexstack.security.security_coder import SecurityCoder


def unsecured(ht_hst: int, tc: int, ext_len: int, port: int) -> bytes:
    """Basic Header (NH 1) | Common Header (NH BTP-B, HT/HST, TC) | ext | BTP-B | payload."""
    return b"".join([
        bytes([0x11, 0x00, 0x1A, 0x01, 0x20, ht_hst, tc, 0x00, 0x00, 0x20, 0x01, 0x00]),
        bytes([0xEE]) * ext_len,
        port.to_bytes(2, "big"),
        bytes([0, 0, 0xCA, 0xFE]),
    ])


def signed(inner: bytes, long_length: bool) -> bytes:
    """The same packet signed, laid out by hand: Basic Header NH 2 and the rest in unsecuredData."""
    body = inner[4:]
    length = bytes([0x82, len(body) >> 8, len(body) & 0xFF]) if long_length else bytes([len(body)])
    return b"".join([
        bytes([0x12, 0x00, 0x1A, 0x01, 0x03, 0x81, 0x00, 0x40, 0x03, 0x80]),
        length,
        body,
        bytes([0x5A]) * 40,
    ])


def signed_with_coder(inner: bytes, padding: int) -> bytes:
    """The packet signed as the stack encodes it (EtsiTs103097Data, COER)."""
    data = {
        "protocolVersion": 3,
        "content": (
            "signedData",
            {
                "hashId": "sha256",
                "tbsData": {
                    "payload": {
                        "data": {
                            "protocolVersion": 3,
                            "content": ("unsecuredData", inner[4:] + bytes(padding)),
                        }
                    },
                    "headerInfo": {"psid": 36, "generationTime": 600_000_000_000_000},
                },
                "signer": ("digest", bytes(8)),
                "signature": (
                    "ecdsaNistP256Signature",
                    {"rSig": ("x-only", bytes(32)), "sSig": bytes(32)},
                ),
            },
        ),
    }
    return bytes([0x12, 0x00, 0x1A, 0x01]) + SecurityCoder().encode_etsi_ts_103097_data_signed(data)


class TestCv2xFlow(unittest.TestCase):
    """Flow choice and priority of GN packets."""

    def test_cam_goes_to_sps_and_denm_to_the_event_flow(self):
        """CAM (port 2001) on SPS; DENM, VAM and others on the event flow."""
        info = gn_tx_info(unsecured(0x50, 0, 28, BTP_PORT_CAM))
        self.assertEqual(info, GnTxInfo(traffic_class_id=0, btp_destination_port=2001))
        self.assertIs(default_flow(info), Cv2xFlow.SPS)
        denm = gn_tx_info(unsecured(0x40, 0, 44, 2002))
        self.assertIs(default_flow(denm), Cv2xFlow.EVENT, "a DENM is event-driven whatever its TC")
        vam = gn_tx_info(unsecured(0x50, 0, 28, 2018))
        self.assertIs(default_flow(vam), Cv2xFlow.EVENT)

    def test_signed_packets_are_read_inside_the_signed_data(self):
        """TC and port come from the Common Header inside the 1609.2 signed data."""
        cam = unsecured(0x50, 2, 28, BTP_PORT_CAM)
        for long_length in (False, True):
            self.assertEqual(
                gn_tx_info(signed(cam, long_length)),
                GnTxInfo(traffic_class_id=2, btp_destination_port=2001),
            )
        denm = gn_tx_info(signed(unsecured(0x40, 1, 44, 2002), False))
        self.assertEqual((denm.traffic_class_id, denm.btp_destination_port), (1, 2002))

    def test_signed_packets_encoded_by_the_security_coder(self):
        """The prefix parser reads packets encoded by the ASN.1 coder (short and long length)."""
        for padding in (0, 300):
            denm = signed_with_coder(unsecured(0x40, 1, 44, 2002), padding)
            self.assertEqual(
                gn_tx_info(denm), GnTxInfo(traffic_class_id=1, btp_destination_port=2002)
            )

    def test_unparsable_packets(self):
        """Short packets, external payloads and beacons."""
        self.assertIsNone(gn_tx_info(b"\x11\x00\x00"))
        external = bytearray(signed(unsecured(0x50, 0, 28, 2001), False))
        external[7] = 0x20
        self.assertIsNone(gn_tx_info(bytes(external)))
        beacon = bytearray(unsecured(0x10, 0, 24, 0))
        beacon[4] = 0x00
        self.assertIsNone(gn_tx_info(bytes(beacon)).btp_destination_port)

    def test_tx_decision_per_packet(self):
        """Flow and IPv6 Traffic Class of each packet."""
        cam = signed(unsecured(0x50, 2, 28, BTP_PORT_CAM), False)
        self.assertEqual(tx_decision(cam), (Cv2xFlow.SPS, 3))
        denm = signed(unsecured(0x40, 0, 44, 2002), True)
        self.assertEqual(tx_decision(denm), (Cv2xFlow.EVENT, 1))
        self.assertEqual(tx_decision(b"\x12\x00\x00\x00\xff"), (Cv2xFlow.EVENT, 8))
        self.assertEqual(tx_decision(cam, lambda _: Cv2xFlow.EVENT), (Cv2xFlow.EVENT, 3))

    def test_priority_follows_ts_103_836_4_3_and_telux(self):
        """TC 0..7 -> PPPP 1..8 -> Telux 0..7; traffic class = Telux priority + 1."""
        self.assertEqual([pppp(tc) for tc in range(8)], list(range(1, 9)))
        self.assertEqual(pppp(40), 8)
        self.assertEqual(telux_priority(pppp(0)), 0)
        self.assertEqual(telux_priority(pppp(7)), 7)
        self.assertEqual(ipv6_traffic_class(pppp(2)), 3)
        # The CAM flow at the CA Basic Service's default class: TC 2, PPPP 3,
        # Telux priority 2.
        self.assertEqual(CAM_TRAFFIC_CLASS_ID, P_CAM_TRAFFIC_CLASS_ID)
        self.assertEqual(Cv2xSpsConfig().telux_priority(), 2)
        self.assertEqual(Cv2xSpsConfig(cam_traffic_class_id=0).telux_priority(), 0)
        self.assertEqual(CAM_SPS_RESERVED_BYTES, 522)


class FakeNewCv2x:
    """cv2xlinklayer.CV2XLinkLayer with the SPS configuration and per-packet priority."""

    def __init__(self, sps_priority=0, sps_periodicity_ms=100, sps_reserved_bytes=522):
        self.config = (sps_priority, sps_periodicity_ms, sps_reserved_bytes)
        self.sent = []

    def send_sps_flow(self, data, traffic_class=3):
        """Record an SPS send."""
        self.sent.append(("sps", data, traffic_class))

    def send_event_mode(self, data, traffic_class=3):
        """Record an event send."""
        self.sent.append(("event", data, traffic_class))

    def receive(self):
        """Nothing received."""
        return b""


class FakeOldCv2x:
    """cv2xlinklayer.CV2XLinkLayer built before the SPS configuration."""

    def __init__(self):
        self.sent = []

    def send_sps_flow(self, data):
        """Record an SPS send."""
        self.sent.append(("sps", data))

    def send_event_mode(self, data):
        """Record an event send."""
        self.sent.append(("event", data))

    def receive(self):
        """Nothing received."""
        return b""


def make_link_layer(fake_class, **kwargs):
    """A PythonCV2XLinkLayer on a fake cv2xlinklayer module, without its RX process."""
    module = types.ModuleType("flexstack.linklayer.cv2xlinklayer")
    module.CV2XLinkLayer = fake_class
    with patch.dict(sys.modules, {"flexstack.linklayer.cv2xlinklayer": module}):
        sys.modules.pop("flexstack.linklayer.cv2x_link_layer", None)
        from flexstack.linklayer.cv2x_link_layer import (  # pylint: disable=import-outside-toplevel
            PythonCV2XLinkLayer,
        )
        with patch("multiprocessing.Process"), patch("threading.Thread"):
            link_layer = PythonCV2XLinkLayer(lambda _: None, **kwargs)
    sys.modules.pop("flexstack.linklayer.cv2x_link_layer", None)
    return link_layer


class TestPythonCv2xLinkLayer(unittest.TestCase):
    """Flows and priorities through the C-V2X link layer."""

    def test_reservation_and_flows(self):
        """SPS reservation from the CAM TC; CAM on SPS, DENM on the event flow, with their PPPP."""
        # The default reservation: the CAM TC 2, Telux priority 2 (PPPP 3).
        link_layer = make_link_layer(FakeNewCv2x)
        radio = link_layer.link_layer
        self.assertEqual(radio.config, (2, 100, 522))
        self.assertEqual(
            make_link_layer(FakeNewCv2x, sps_config=Cv2xSpsConfig(cam_traffic_class_id=0))
            .link_layer.config,
            (0, 100, 522),
        )
        cam = signed(unsecured(0x50, 2, 28, BTP_PORT_CAM), False)
        denm = signed(unsecured(0x40, 0, 44, 2002), False)
        link_layer.send(cam)
        link_layer.send(denm)
        self.assertEqual(
            radio.sent, [("sps", b"\x03" + cam, 3), ("event", b"\x03" + denm, 1)]
        )

    def test_old_extension_still_separates_cams_and_denms(self):
        """Without per-packet priority the flows are still chosen per packet."""
        with self.assertLogs("flexstack.linklayer.cv2x_link_layer", level="WARNING"):
            link_layer = make_link_layer(FakeOldCv2x)
        radio = link_layer.link_layer
        cam = unsecured(0x50, 0, 28, BTP_PORT_CAM)
        denm = unsecured(0x40, 0, 44, 2002)
        link_layer.send(cam)
        link_layer.send(denm)
        self.assertEqual(radio.sent, [("sps", b"\x03" + cam), ("event", b"\x03" + denm)])


if __name__ == "__main__":
    unittest.main()
