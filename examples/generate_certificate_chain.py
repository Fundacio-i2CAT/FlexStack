"""
Generate a C-ITS certificate chain Root CA → Authorization Authority → AT1 … ATn,
or extend an existing chain with more Authorization Tickets.

- **Root Certificate Authority (Root CA)**: self-signed, grants all issue permissions
  with a chain depth of 2 so it can issue AA certificates.
- **Authorization Authority (AA)**: issued by the Root CA, grants issue permissions for
  CAM (psid 36), DENM (psid 37), VAM (psid 638) and GN-MGMT (psid 141, secured
  Beacons) with a chain depth of 1 so it can issue AT certificates.
- **Authorization Tickets (AT1 … ATn)**: issued by the AA, one per ITS station.

All ATs share the same Root CA and AA so they trust each other's signed messages.

The DENM permission of every AT carries a BitmapSsp (ETSI TS 103 831 V2.3.1 clause
6.2.2.2, Table 10): the sign service only signs a DENM with an AT whose SSP grants the
bit of its cause code, so an AT without it cannot send DENMs with a cause code. By
default the SSP grants every cause code (``02FFFFFFFC``).

Two files are written per entity to the certificate directory (default: ``certs/``
next to this script):

- ``<name>.cert`` – OER-encoded certificate (EtsiTs103097Certificate format).
- ``<name>.pem``  – EC private key in PEM format.

These files are consumed by the secured examples, which accept ``--at N`` to select
the AT ``at<N>`` the station signs with.

Usage::

    # New chain with AT1 and AT2
    python examples/generate_certificate_chain.py
    # New chain with 10 ATs in another directory
    python examples/generate_certificate_chain.py --certs-dir my_certs --ats 10
    # Add 3 ATs to the existing chain (AT3, AT4, AT5 when AT1 and AT2 exist)
    python examples/generate_certificate_chain.py --extend --ats 3

Mirrors ``examples/generate_certificate_chain.rs`` of RustFlexstack.

References
----------
- ETSI TS 103 097 V2.1.1 – Security header and certificate formats for ITS
- ETSI TS 103 831 V2.3.1 – DEN service (DENM SSP, Table 10)
- ETSI EN 302 636-4-1 V1.4.1 – GeoNetworking
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import time

# Ensure ../src (relative to this file) is on PYTHONPATH so local modules can be imported
_this_dir = os.path.dirname(os.path.abspath(__file__))
_src_dir = os.path.normpath(os.path.join(_this_dir, "..", "src"))
if _src_dir not in sys.path:
    sys.path.insert(0, _src_dir)

from flexstack.security.certificate import Certificate, OwnCertificate  # noqa: E402
from flexstack.security.ecdsa_backend import PythonECDSABackend  # noqa: E402

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

# ITS-AID / PSID values covered by the generated certificates
PSID_CAM = 36
PSID_DENM = 37
PSID_VAM = 638
# GN-MGMT: signs the secured Beacons and LS Request / Reply of the GeoNetworking router,
# SSP absent (ETSI TS 103 836-4-1 V2.2.1 tables 22, 24 and 26; ETSI TS 102 965)
PSID_GN_MGMT = 141
ALL_PSIDS = (PSID_CAM, PSID_DENM, PSID_VAM, PSID_GN_MGMT)

# DENM BitmapSsp granting every cause code of ETSI TS 103 831 V2.3.1 Table 10: octet 0
# is the SSP version, octets 1-4 one bit per cause code (octet 4 holds the six
# release-2 codes in its upper bits).
DENM_SSP_ALL_CAUSE_CODES = bytes([0x02, 0xFF, 0xFF, 0xFF, 0xFC])

# Duration choice and value for the certificate validity period.
# Uses the "years" choice of the ETSI TS 103 097 Duration CHOICE type, which accepts
# a Uint16 (0–65535) representing the number of years.
VALIDITY_DURATION = ("years", 10)

# ITS epoch: 2004-01-01 00:00:00 UTC in Unix seconds.
# ValidityPeriod.start is a Time32 counting seconds *since* this epoch.
ITS_EPOCH = 1072915200

# CRACA identifier – must be 0x000000 per §6 of ETSI TS 103 097 (not revoked via 1609.2 mechanisms)
CRACA_ID = b"\x00\x00\x00"

# Default directory where certificate and key files are written
CERTS_DIR = os.path.join(_this_dir, "certs")

_AT_FILE = re.compile(r"^at(\d+)\.cert$")


# ---------------------------------------------------------------------------
# Helper – TBS certificate dictionaries
# ---------------------------------------------------------------------------

def _current_its_time() -> int:
    """
    Return the current UTC time as a Time32 value (seconds since the ITS epoch).
    """
    return int(time.time()) - ITS_EPOCH


def _make_root_ca_tbs() -> dict:
    """
    Return the ToBeSignedCertificate dict for a Root Certificate Authority.

    The Root CA is self-signed and grants *all* subject issue permissions with a
    ``minChainLength`` of 2, which allows it to issue authorization authority
    certificates (chain depth 1) that can in turn issue authorization tickets.
    """
    return {
        "id": ("name", "root-ca.example"),
        "cracaId": CRACA_ID,
        "crlSeries": 0,
        "validityPeriod": {"start": _current_its_time(), "duration": VALIDITY_DURATION},
        "certIssuePermissions": [
            {
                "subjectPermissions": ("all", None),
                "minChainLength": 2,
                "chainLengthRange": 0,
                "eeType": (b"\x00", 1),
            }
        ],
        "verifyKeyIndicator": (
            "verificationKey",
            ("ecdsaNistP256", ("fill", None)),
        ),
    }


def _make_aa_tbs() -> dict:
    """
    Return the ToBeSignedCertificate dict for an Authorization Authority.

    It carries explicit issue permissions (any SSP) for the CAM, DENM, VAM and GN-MGMT
    PSIDs so that only authorization tickets for those services can be issued from
    this AA. The ``minChainLength`` of 1 means the AA can issue end-entity (AT)
    certificates.
    """
    return {
        "id": ("name", "aa.example"),
        "cracaId": CRACA_ID,
        "crlSeries": 0,
        "validityPeriod": {"start": _current_its_time(), "duration": VALIDITY_DURATION},
        "certIssuePermissions": [
            {
                "subjectPermissions": ("explicit", [{"psid": psid} for psid in ALL_PSIDS]),
                "minChainLength": 1,
                "chainLengthRange": 0,
                "eeType": (b"\x00", 1),
            }
        ],
        "verifyKeyIndicator": (
            "verificationKey",
            ("ecdsaNistP256", ("fill", None)),
        ),
    }


def at_app_permissions(denm_ssp: bytes | None) -> list:
    """
    appPermissions of an AT: every PSID without SSP, except DENM, which carries
    ``denm_ssp`` as BitmapSsp when given.
    """
    permissions = []
    for psid in ALL_PSIDS:
        entry: dict = {"psid": psid}
        if psid == PSID_DENM and denm_ssp is not None:
            entry["ssp"] = ("bitmapSsp", denm_ssp)
        permissions.append(entry)
    return permissions


def _make_at_tbs(denm_ssp: bytes | None) -> dict:
    """
    Return the ToBeSignedCertificate dict for an Authorization Ticket.

    The AT is the end-entity certificate used by an ITS station to sign outgoing
    messages. Its ``appPermissions`` list the PSIDs that messages signed with it may
    carry (see :func:`at_app_permissions`).
    """
    return {
        "id": ("none", None),
        "cracaId": CRACA_ID,
        "crlSeries": 0,
        "validityPeriod": {"start": _current_its_time(), "duration": VALIDITY_DURATION},
        "appPermissions": at_app_permissions(denm_ssp),
        "verifyKeyIndicator": (
            "verificationKey",
            ("ecdsaNistP256", ("fill", None)),
        ),
    }


# ---------------------------------------------------------------------------
# Chain generation
# ---------------------------------------------------------------------------

def parse_ssp(text: str) -> bytes:
    """Parse a BitmapSsp given in hex (1 to 31 octets, IEEE 1609.2 BitmapSsp)."""
    hex_text = text[2:] if text.startswith("0x") else text
    if not hex_text or len(hex_text) % 2 or len(hex_text) > 62:
        raise ValueError(f"SSP {text!r}: expected 1 to 31 octets in hex")
    try:
        return bytes.fromhex(hex_text)
    except ValueError as e:
        raise ValueError(f"SSP {text!r}: {e}") from e


def existing_at_indices(certs_dir: str) -> list[int]:
    """Indices k of the ``at<k>.cert`` files in ``certs_dir``, sorted."""
    if not os.path.isdir(certs_dir):
        return []
    indices = []
    for name in os.listdir(certs_dir):
        match = _AT_FILE.match(name)
        if match:
            indices.append(int(match.group(1)))
    return sorted(indices)


def _write_cert(certs_dir: str, cert: OwnCertificate, backend: PythonECDSABackend, name: str) -> None:
    """Write ``<name>.cert`` (OER certificate) and ``<name>.pem`` (private key)."""
    with open(os.path.join(certs_dir, f"{name}.cert"), "wb") as f:
        f.write(cert.encode())
    with open(os.path.join(certs_dir, f"{name}.pem"), "wb") as f:
        f.write(backend.export_signing_key(cert.key_id))
    print(f"  -> {name}.cert ({len(cert.encode())} bytes) + {name}.pem")


def _issue_ats(
    certs_dir: str, backend: PythonECDSABackend, aa: OwnCertificate,
    first: int, count: int, denm_ssp: bytes | None,
) -> list[int]:
    """Issue ATs ``first .. first + count - 1`` from ``aa`` and write them."""
    issued = []
    for index in range(first, first + count):
        at = OwnCertificate.initialize_certificate(
            backend=backend, to_be_signed_certificate=_make_at_tbs(denm_ssp), issuer=aa)
        if not at.verify(backend):
            raise ValueError(f"AT{index} does not verify against the AA")
        print(f"AT{index:<6} HashedId8: {at.as_hashedid8().hex()}")
        _write_cert(certs_dir, at, backend, f"at{index}")
        issued.append(index)
    return issued


def generate_chain(certs_dir: str, ats: int = 2,
                   denm_ssp: bytes | None = DENM_SSP_ALL_CAUSE_CODES) -> list[int]:
    """
    Create a new chain Root CA → AA → AT1..AT``ats`` in ``certs_dir``, overwriting
    any existing root_ca, aa and at1..atN files. Returns the AT indices issued.
    """
    os.makedirs(certs_dir, exist_ok=True)
    backend = PythonECDSABackend()

    root_ca = OwnCertificate.initialize_certificate(
        backend=backend, to_be_signed_certificate=_make_root_ca_tbs(), issuer=None)
    print(f"Root CA  HashedId8: {root_ca.as_hashedid8().hex()}")
    aa = OwnCertificate.initialize_certificate(
        backend=backend, to_be_signed_certificate=_make_aa_tbs(), issuer=root_ca)
    print(f"AA       HashedId8: {aa.as_hashedid8().hex()}")
    if not root_ca.verify(backend) or not aa.verify(backend):
        raise ValueError("the new Root CA / AA do not verify")

    _write_cert(certs_dir, root_ca, backend, "root_ca")
    _write_cert(certs_dir, aa, backend, "aa")
    issued = _issue_ats(certs_dir, backend, aa, 1, ats, denm_ssp)

    stale = [k for k in existing_at_indices(certs_dir) if k > ats]
    if stale:
        print(f"\nWarning: {certs_dir} still holds at{stale}.cert from an older chain; "
              "they are not issued by the new AA and will not verify.")
    return issued


def extend_chain(certs_dir: str, ats: int = 1,
                 denm_ssp: bytes | None = DENM_SSP_ALL_CAUSE_CODES) -> list[int]:
    """
    Add ``ats`` ATs to the chain in ``certs_dir`` (root_ca.cert, aa.cert, aa.pem),
    numbered after the highest existing ``at<k>.cert``. Returns the AT indices issued.
    """
    def read(name: str) -> bytes:
        path = os.path.join(certs_dir, name)
        try:
            with open(path, "rb") as f:
                return f.read()
        except OSError as e:
            raise FileNotFoundError(
                f"{path}: {e.strerror} (--extend needs an existing chain; "
                "run without --extend first)") from e

    backend = PythonECDSABackend()
    root_ca = Certificate().decode(read("root_ca.cert"), issuer=None)
    aa_cert = Certificate().decode(read("aa.cert"), issuer=root_ca)
    if not root_ca.verify(backend) or not aa_cert.verify(backend):
        raise ValueError(f"{certs_dir}: aa.cert is not issued by root_ca.cert")
    key_id = backend.import_signing_key(read("aa.pem"))
    aa = OwnCertificate(certificate=aa_cert.certificate, issuer=root_ca, key_id=key_id)
    print(f"Root CA  HashedId8: {root_ca.as_hashedid8().hex()}")
    print(f"AA       HashedId8: {aa.as_hashedid8().hex()}")

    indices = existing_at_indices(certs_dir)
    first = indices[-1] + 1 if indices else 1
    # _issue_ats checks every AT against aa.cert, so an aa.pem that does not belong
    # to aa.cert is reported instead of writing unusable ATs.
    return _issue_ats(certs_dir, backend, aa, first, ats, denm_ssp)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def _positive_int(text: str) -> int:
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return value


def _ssp_arg(text: str) -> bytes:
    try:
        return parse_ssp(text)
    except ValueError as e:
        raise argparse.ArgumentTypeError(str(e)) from e


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Command-line options (same as the Rust example)."""
    parser = argparse.ArgumentParser(
        description="Generate an ETSI TS 103 097 certificate chain Root CA -> AA -> "
                    "AT1..ATn, or extend an existing chain with more ATs.")
    parser.add_argument("--certs-dir", default=CERTS_DIR,
                        help="certificate directory [default: certs/ next to this script]")
    parser.add_argument("--ats", type=_positive_int, default=2,
                        help="number of Authorization Tickets to issue [default: 2]")
    parser.add_argument("--extend", action="store_true",
                        help="add the ATs to the chain in --certs-dir (needs root_ca.cert, "
                             "aa.cert and aa.pem), numbered after the highest existing "
                             "at<k>.cert; without it a new chain is created and any existing "
                             "root_ca, aa and at1..atN files are overwritten")
    ssp = parser.add_mutually_exclusive_group()
    ssp.add_argument("--denm-ssp", type=_ssp_arg, default=DENM_SSP_ALL_CAUSE_CODES,
                     help="DENM BitmapSsp of the ATs, hex (ETSI TS 103 831 Table 10) "
                          "[default: 02FFFFFFFC, every cause code]")
    ssp.add_argument("--no-denm-ssp", dest="denm_ssp", action="store_const", const=None,
                     help="issue the ATs without DENM SSP (they cannot sign DENMs with a "
                          "cause code)")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    """Generate or extend the certificate chain."""
    args = parse_args(argv)
    try:
        if args.extend:
            issued = extend_chain(args.certs_dir, args.ats, args.denm_ssp)
        else:
            issued = generate_chain(args.certs_dir, args.ats, args.denm_ssp)
    except (OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        sys.exit(1)
    ssp = args.denm_ssp.hex().upper() if args.denm_ssp is not None else "none"
    print(f"\nDone. Issued AT{issued[0]}..AT{issued[-1]} (DENM SSP {ssp}) in {args.certs_dir}")
    print("\nRun a station with, e.g.:")
    print(f"  python examples/secured_cam_sender_and_receiver.py --at {issued[0]}")


if __name__ == "__main__":
    main()
