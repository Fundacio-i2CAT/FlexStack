"""
C-V2X transmit flows: which flow a GeoNetworking packet takes, its priority,
and the SPS reservation of the CAM flow.

The Qualcomm Telematics SDK offers two kinds of transmit flow:

- an **SPS flow** (Semi-Persistent Scheduling): the modem reserves
  ``nbytesReserved`` octets every ``periodicityMs`` at the flow's priority;
- an **event flow**: one transmission per packet, prioritised on the air by
  the IPv6 Traffic Class of each packet.

Policy implemented here (mirrors ``rustflexstack::link_layer::cv2x_flow``):

- **CAMs** (BTP destination port 2001, ETSI TS 103 248) take the SPS flow;
  **every other packet** (DENM, VAM, CPM, ...) takes the event flow. A DENM is
  event-driven and must not ride on, or break, the CAM reservation.
- **Priority** is the ProSe Per-Packet Priority of the packet's GN traffic
  class: PPPP = TC ID + 1 (ETSI TS 103 836-4-3 Table 3). Telux numbers the
  eight 3GPP levels 0 (``MOST_URGENT``) to 7 (``PRIORITY_BACKGROUND``), i.e.
  PPPP - 1, and ``v2x_convert_priority_to_traffic_class`` (libv2x_radio)
  gives the IPv6 Traffic Class as that priority + 1, i.e. the PPPP.
- **SPS reservation**: the CAM flow reserves the largest CAM the stack sends,
  :data:`CAM_SPS_RESERVED_BYTES`, every 100 ms (the shortest CAM interval,
  ETSI EN 302 637-2), at the priority of the CAM traffic class (by default
  :data:`CAM_TRAFFIC_CLASS_ID`, PPPP 3).

The traffic class and BTP port are read from the packet, unsecured or inside
the IEEE 1609.2 signed data (ETSI TS 103 097), without decoding the whole
ASN.1 structure: see :func:`gn_tx_info`.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum

BTP_PORT_CAM = 2001
"""BTP destination port of the CA Basic Service (ETSI TS 103 248)."""

LARGEST_CAM_GN_BYTES = 521
"""Largest GN packet carrying a CAM the stack sends: Basic Header, IEEE 1609.2
signed data with the full AT certificate as signer, Common and SHB headers,
BTP-B, and a CAM with the low frequency container and its full 23-point path
history. Measured on the stack's signed CAMs. A different AT certificate
(region, permissions) changes it: set :attr:`Cv2xSpsConfig.reserved_bytes`
from the certificate in use."""

CAM_SPS_RESERVED_BYTES = LARGEST_CAM_GN_BYTES + 1
"""SPS reservation of the CAM flow: the largest CAM plus the one-octet Non-IP
Type header (3GPP TS 24.334 11.5) written to the socket."""

CAM_SPS_PERIODICITY_MS = 100
"""SPS reservation period: the shortest CAM generation interval."""

CAM_TRAFFIC_CLASS_ID = 2
"""Default GN TC ID of the CAMs, the CA Basic Service's (``P_CAM_TRAFFIC_CLASS_ID``,
``pCamTrafficClass`` of the C2C-CC Basic System Profile): the SPS flow is at its
PPPP, 3."""


class Cv2xFlow(Enum):
    """Transmit flow of a packet."""

    SPS = "sps"
    EVENT = "event"


@dataclass(frozen=True)
class GnTxInfo:
    """What the flow choice needs from a GN packet."""

    traffic_class_id: int
    """TC ID of the Common Header (6 bits)."""
    btp_destination_port: int | None
    """BTP destination port, when the packet carries BTP-A / BTP-B."""


@dataclass(frozen=True)
class Cv2xSpsConfig:
    """Configuration of the CAM SPS flow."""

    cam_traffic_class_id: int = CAM_TRAFFIC_CLASS_ID
    """GN traffic class of the CAMs: the SPS flow priority is its PPPP."""
    periodicity_ms: int = CAM_SPS_PERIODICITY_MS
    """Reservation period (ms)."""
    reserved_bytes: int = CAM_SPS_RESERVED_BYTES
    """Octets reserved every period."""

    def telux_priority(self) -> int:
        """Telux ``Priority`` of the SPS flow."""
        return telux_priority(pppp(self.cam_traffic_class_id))


def pppp(tc_id: int) -> int:
    """PPPP (1..8) of GN traffic class ``tc_id`` (ETSI TS 103 836-4-3 Table 3);
    TC IDs above 7 map to the lowest priority."""
    return min(tc_id, 7) + 1


def telux_priority(pppp_value: int) -> int:
    """Telux ``Priority`` / ``v2x_priority_et`` (0 most urgent .. 7 background) of a PPPP."""
    return min(max(pppp_value, 1), 8) - 1


def ipv6_traffic_class(pppp_value: int) -> int:
    """IPv6 Traffic Class that gives a packet on the event flow priority ``pppp_value``:
    ``v2x_convert_priority_to_traffic_class(telux_priority) = telux_priority + 1``."""
    return telux_priority(pppp_value) + 1


def default_flow(info: GnTxInfo) -> Cv2xFlow:
    """Default flow choice: CAMs on SPS, everything else on the event flow."""
    if info.btp_destination_port == BTP_PORT_CAM:
        return Cv2xFlow.SPS
    return Cv2xFlow.EVENT


def tx_decision(
    gn: bytes, classifier: Callable[[GnTxInfo], Cv2xFlow] = default_flow
) -> tuple[Cv2xFlow, int]:
    """Flow and IPv6 Traffic Class of GN packet ``gn``, chosen by ``classifier``.
    A packet that cannot be parsed takes the event flow at the lowest priority,
    so it never displaces the CAM reservation."""
    info = gn_tx_info(gn)
    if info is None:
        return Cv2xFlow.EVENT, ipv6_traffic_class(pppp(7))
    return classifier(info), ipv6_traffic_class(pppp(info.traffic_class_id))


_EXTENDED_HEADER_LEN = {
    (1, None): 24,  # Beacon: SO PV
    (2, None): 48,  # GeoUnicast
    (3, None): 44,  # GeoAnycast
    (4, None): 44,  # GeoBroadcast
    (5, 0): 28,  # SHB: SO PV + 4 reserved
    (5, 1): 28,  # multi-hop TSB
    (6, 0): 36,  # LS request
    (6, 1): 48,  # LS reply
}


def _extended_header_len(ht: int, hst: int) -> int | None:
    """Length of the GN Extended Header of header type ``ht`` / subtype ``hst``
    (ETSI EN 302 636-4-1 clause 9.8), or ``None`` for an unknown type."""
    return _EXTENDED_HEADER_LEN.get((ht, None), _EXTENDED_HEADER_LEN.get((ht, hst)))


def _coer_length(buf: bytes, i: int) -> tuple[int, int] | None:
    """COER length determinant at ``buf[i]`` (ITU-T X.696 8.6): (length, next index)."""
    if i >= len(buf):
        return None
    first = buf[i]
    i += 1
    if first & 0x80 == 0:
        return first, i
    n = first & 0x7F
    if n == 0 or n > 4 or i + n > len(buf):
        return None
    return int.from_bytes(buf[i:i + n], "big"), i + n


def _common_header_onwards(gn: bytes) -> bytes | None:
    """The bytes after the Basic Header that start with the Common Header: the
    packet itself when unsecured (Basic Header NH = 1), else the
    ``unsecuredData`` inside the signed data (NH = 2)::

        Ieee1609Dot2Data   03 (protocolVersion) 81 (signedData)
        SignedData         hashId (1)
         ToBeSignedData    SignedDataPayload preamble (data present: bit 6)
          Ieee1609Dot2Data 03 80 (unsecuredData) length  <Common Header ...>
    """
    if len(gn) < 4:
        return None
    nh = gn[0] & 0x0F
    rest = gn[4:]
    if nh == 1:
        return rest
    # Signed data whose payload (preamble bit 6: data present) is unsecuredData.
    if (
        nh != 2
        or len(rest) < 6
        or rest[:2] != b"\x03\x81"
        or not rest[3] & 0x40
        or rest[4:6] != b"\x03\x80"
    ):
        return None
    parsed = _coer_length(rest, 6)
    if parsed is None or parsed[1] + parsed[0] > len(rest):
        return None
    length, i = parsed
    return rest[i:i + length]


def gn_tx_info(gn: bytes) -> GnTxInfo | None:
    """Traffic class and BTP destination port of a GN packet (unsecured or
    signed), or ``None`` when it cannot be parsed."""
    ch = _common_header_onwards(gn)
    if ch is None or len(ch) < 8:
        return None
    next_header = ch[0] >> 4
    ht, hst = ch[1] >> 4, ch[1] & 0x0F
    port = None
    if next_header in (1, 2):
        ext = _extended_header_len(ht, hst)
        if ext is not None and len(ch) >= 8 + ext + 2:
            port = int.from_bytes(ch[8 + ext:8 + ext + 2], "big")
    return GnTxInfo(traffic_class_id=ch[2] & 0x3F, btp_destination_port=port)
