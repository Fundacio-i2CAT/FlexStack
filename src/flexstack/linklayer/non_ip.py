"""
Non-IP Type header of GeoNetworking packets over C-V2X (LTE-V2X / NR-V2X PC5).

The C-V2X modem builds the MAC, RLC and PDCP headers (PDCP SDU Type Non-IP).
The stack adds the one-octet Non-IP Type header of 3GPP TS 24.334 clause 11.5,
which carries the V2X message family (TS 24.386 clause 7.1): 3 for ETSI-ITS.

On reception, ETSI TS 103 836-4-3 clause 6.2 delivers an SDU to GeoNetworking
only when its Non-IP Type is 3. Other message families (IEEE 1609, ISO, CCSA)
are not for the GN protocol.

Mirrors ``rustflexstack::link_layer::packet_consts``.
"""
from __future__ import annotations

NON_IP_TYPE_ETSI_ITS = 0x03
"""V2X message family ETSI-ITS (3GPP TS 24.386 clause 7.1)."""


def add_non_ip_type(gn_packet: bytes) -> bytes:
    """Prepend the ETSI-ITS Non-IP Type header to a GeoNetworking packet."""
    return bytes([NON_IP_TYPE_ETSI_ITS]) + gn_packet


def strip_non_ip_type(sdu: bytes) -> bytes | None:
    """The GeoNetworking packet of a received non-IP SDU, or ``None`` when the
    SDU is not of the ETSI-ITS message family or carries no packet."""
    if len(sdu) > 1 and sdu[0] == NON_IP_TYPE_ETSI_ITS:
        return sdu[1:]
    return None
