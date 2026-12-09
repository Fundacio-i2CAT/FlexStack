"""
Send and receive CAM (Cooperative Awareness Messages) with C-ITS security.

This example is an extension of :mod:`cam_sender_and_receiver` that enables the
GeoNetworking security layer so that every outgoing CAM is ETSI TS 103 097-signed
and every incoming secured packet is verified before being delivered to the upper
layers.

Prerequisites
-------------
Run :mod:`generate_certificate_chain` first to create the certificate files::

    python examples/generate_certificate_chain.py

The script expects the following files inside an ``examples/certs/`` directory
(relative to this file):

- ``root_ca.cert`` / ``root_ca.pem`` – Root CA OER certificate and private key.
- ``aa.cert``      / ``aa.pem``      – Authorization Authority OER cert and key.
- ``at1.cert``     / ``at1.pem``     – Authorization Ticket for station 1.
- ``at2.cert``     / ``at2.pem``     – Authorization Ticket for station 2.

If any file is missing the script prints an informative message and exits.

Two-station setup
-----------------
Run two terminals simultaneously to see cross-station CAM verification::

    # Terminal 1
    python examples/secured_cam_sender_and_receiver.py --at 1

    # Terminal 2
    python examples/secured_cam_sender_and_receiver.py --at 2

Each instance signs outgoing CAMs with its own AT while keeping every AT of the certificate directory
in its :class:`~flexstack.security.certificate_library.CertificateLibrary` as
*known* authorization tickets.  This allows every station to verify messages from
either peer, regardless of whether the message carries a full certificate or only
a digest signer.

Architecture
------------
The security objects are wired into the GeoNetworking router as follows::

    CertificateLibrary (trusted root CA + AA, own ATn, known AT1 + AT2) ─┐
                ↓                                                          │
          SignService  ─────────────────────────────────────────────────┤
                           GNRouter (sign_service, verify_service)
          VerifyService ─────────────────────────────────────────────────┘

References
----------
- ETSI TS 103 097 V2.1.1 – Security header and certificate formats for ITS
- ETSI EN 302 636-4-1 V1.4.1 – GeoNetworking (SECURED_PACKET handling)
- ETSI TS 102 723-8 V1.1.1 – ITS-S security services (SN-SAP)
"""

import os
import sys

# Ensure ../src (relative to this file) is on PYTHONPATH so local modules can be imported
_this_dir = os.path.dirname(os.path.abspath(__file__))
_src_dir = os.path.normpath(os.path.join(_this_dir, "..", "src"))
if _src_dir not in sys.path:
    sys.path.insert(0, _src_dir)

import argparse
import datetime
import math
import random
import time
import logging

from flexstack.facilities.poti import (Poti, PositionMeasurement, StationGeometry, StationType,
                                       SystemClock, TpvSource)
from flexstack.facilities.local_dynamic_map.ldm_classes import ComparisonOperators
from flexstack.facilities.ca_basic_service.cam_transmission_management import VehicleData
from flexstack.facilities.ca_basic_service.ca_basic_service import CooperativeAwarenessBasicService
from flexstack.facilities.local_dynamic_map.ldm_constants import CAM
from flexstack.facilities.local_dynamic_map.ldm_classes import (
    AccessPermission,
    Circle,
    Filter,
    FilterStatement,
    GeometricArea,
    Location,
    OrderTupleValue,
    OrderingDirection,
    SubscribeDataobjectsReq,
    SubscribeDataObjectsResp,
    RegisterDataConsumerReq,
    RegisterDataConsumerResp,
    RequestDataObjectsResp,
    SubscribeDataobjectsResult,
    TimestampIts,
)
from flexstack.facilities.local_dynamic_map.factory import LDMFactory
from flexstack.btp.router import Router as BTPRouter
from flexstack.geonet.gn_address import GNAddress, M, ST, MID
from flexstack.geonet.mib import GnIfType, GnSecurity, MIB
from flexstack.geonet.router import Router as GNRouter
from flexstack.linklayer.raw_link_layer import RawLinkLayer
from flexstack.security.certificate import Certificate, OwnCertificate
from flexstack.security.certificate_library import CertificateLibrary
from flexstack.security.ecdsa_backend import PythonECDSABackend
from flexstack.security.sign_service import SignService
from flexstack.security.verify_service import VerifyService

logging.basicConfig(level=logging.INFO)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

POSITION_COORDINATES = [41.386931, 2.112104]
CERTS_DIR = os.path.join(_this_dir, "certs")


def generate_random_mac_address(locally_administered: bool = True, multicast: bool = False) -> bytes:
    """
    Generate a randomized 6-byte MAC address.

    Parameters
    ----------
    locally_administered : bool
        If *True* (default) the locally-administered bit is set.
    multicast : bool
        If *True* the multicast bit is set; otherwise the address is unicast.

    Returns
    -------
    bytes
        Six-byte MAC address.
    """
    octets = [random.randint(0x00, 0xFF) for _ in range(6)]
    first = octets[0]
    if multicast:
        first |= 0b00000001
    else:
        first &= 0b11111110
    if locally_administered:
        first |= 0b00000010
    else:
        first &= 0b11111101
    octets[0] = first
    return bytes(octets)


MAC_ADDRESS = generate_random_mac_address()
STATION_ID = random.randint(1, 2147483647)


# ---------------------------------------------------------------------------
# Certificate loading
# ---------------------------------------------------------------------------

def _cert_path(name: str) -> str:
    """Return the absolute path to a certificate file inside :data:`CERTS_DIR`."""
    return os.path.join(CERTS_DIR, name)


def _at_indices() -> "list[int]":
    """Indices k of the ``at<k>.cert`` files in CERTS_DIR, sorted."""
    names = os.listdir(CERTS_DIR) if os.path.isdir(CERTS_DIR) else []
    return sorted(int(n[2:-5]) for n in names
                  if n.startswith("at") and n.endswith(".cert") and n[2:-5].isdigit())


def _positive_int(text: str) -> int:
    """argparse type: an integer >= 1."""
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return value


def _check_cert_files(at_index: int) -> None:
    """
    Check that all required certificate files are present.

    Raises
    ------
    SystemExit
        If any required file is missing, a descriptive message is printed and
        the process exits with code 1.
    """
    required = [
        "root_ca.cert", "root_ca.pem",
        "aa.cert", "aa.pem",
        f"at{at_index}.cert", f"at{at_index}.pem",
    ]
    missing = [f for f in required if not os.path.isfile(_cert_path(f))]
    if missing:
        print("Error: the following certificate files are missing:")
        for f in missing:
            print(f"  {_cert_path(f)}")
        print("\nRun the certificate generation script first:")
        print("  python examples/generate_certificate_chain.py")
        sys.exit(1)


def _load_at_as_own(
    backend: PythonECDSABackend, index: int, aa: Certificate
) -> OwnCertificate:
    """
    Load an Authorization Ticket from disk and return it as an :class:`OwnCertificate`.

    The private key stored in ``at<index>.pem`` is imported into *backend* so
    that the returned certificate can be used for signing.

    Parameters
    ----------
    backend : PythonECDSABackend
        The ECDSA backend that will hold the imported private key.
    index : int
        AT index N that determines which ``at<index>.cert`` /
        ``at<index>.pem`` file pair is read.
    aa : Certificate
        The Authorization Authority certificate that issued this AT, used to
        reconstruct the issuer chain.

    Returns
    -------
    OwnCertificate
        The AT certificate with a valid ``key_id`` pointing to the imported key.
    """
    key_pem = open(_cert_path(f"at{index}.pem"), "rb").read()
    key_id = backend.import_signing_key(key_pem)
    cert_bytes = open(_cert_path(f"at{index}.cert"), "rb").read()
    base = Certificate().decode(cert_bytes, issuer=aa)
    return OwnCertificate(certificate=base.certificate, issuer=aa, key_id=key_id)


def _load_at_as_known(index: int, aa: Certificate) -> Certificate:
    """
    Load an Authorization Ticket from disk as a plain :class:`Certificate`.

    Used to populate the ``known_authorization_tickets`` of the library so that
    incoming messages signed with a *digest* signer referencing this AT can be
    verified.

    Parameters
    ----------
    index : int
        AT index N selecting which ``at<index>.cert`` file is read.
    aa : Certificate
        The Authorization Authority certificate that issued this AT.

    Returns
    -------
    Certificate
        The AT certificate linked to its issuer chain.
    """
    cert_bytes = open(_cert_path(f"at{index}.cert"), "rb").read()
    return Certificate().decode(cert_bytes, issuer=aa)


def build_security_stack(at_index: int) -> tuple:
    """
    Load the certificate chain from disk and construct the security objects.

    Reads the OER certificates (Root CA, AA, AT1, AT2) and the selected AT
    private key from :data:`CERTS_DIR` and assembles a
    :class:`~flexstack.security.certificate_library.CertificateLibrary`,
    a :class:`~flexstack.security.sign_service.SignService` and a
    :class:`~flexstack.security.verify_service.VerifyService`.

    Every AT of the certificate directory is registered as a *known* authorization ticket so that
    this station can verify digest-signed messages from either peer without
    waiting for a full-certificate transmission.

    Parameters
    ----------
    at_index : int
        Which AT (at<N>) this station uses for signing outgoing messages.

    Returns
    -------
    tuple[SignService, VerifyService]
        The configured sign and verify services ready to be passed to the
        :class:`~flexstack.geonet.router.Router`.

    Raises
    ------
    SystemExit
        If any certificate file is missing (see :func:`_check_cert_files`).
    """
    _check_cert_files(at_index)

    backend = PythonECDSABackend()

    # ------------------------------------------------------------------
    # Load Root CA (self-signed)
    # ------------------------------------------------------------------
    root_ca_bytes = open(_cert_path("root_ca.cert"), "rb").read()
    root_ca = Certificate().decode(root_ca_bytes, issuer=None)

    # ------------------------------------------------------------------
    # Load Authorization Authority (issued by Root CA)
    # ------------------------------------------------------------------
    aa_bytes = open(_cert_path("aa.cert"), "rb").read()
    aa = Certificate().decode(aa_bytes, issuer=root_ca)

    # ------------------------------------------------------------------
    # Load the signing AT (OwnCertificate with private key) and both ATs
    # as known authorization tickets for peer verification.
    # ------------------------------------------------------------------
    own_at = _load_at_as_own(backend, at_index, aa)
    peer_ats = [_load_at_as_known(k, aa) for k in _at_indices() if k != at_index]

    # ------------------------------------------------------------------
    # Build CertificateLibrary with the full chain of trust.
    # - known_authorization_tickets: every AT in CERTS_DIR (for digest verification)
    # - own_certificates: the station's own AT (for signing)
    # ------------------------------------------------------------------
    cert_library = CertificateLibrary(
        ecdsa_backend=backend,
        root_certificates=[root_ca],
        aa_certificates=[aa],
        at_certificates=[own_at, *peer_ats],
    )
    cert_library.add_own_certificate(own_at)

    sign_service = SignService(backend=backend, certificate_library=cert_library)
    verify_service = VerifyService(backend=backend, certificate_library=cert_library, sign_service=sign_service)

    return sign_service, verify_service


# ---------------------------------------------------------------------------
# Randomized moving location service
# ---------------------------------------------------------------------------

class _RandomTrajectoryLocationService:
    """
    Thread-based location service that simulates a moving vehicle.

    Updates are emitted every 80 ms (below T_CheckCamGen = 100 ms) so the
    CA Basic Service timer always has fresh data.  The heading changes by a
    random ±5–15 ° on every step, which consistently exceeds the 4 ° Condition-1
    threshold and sustains 10 Hz CAM generation.
    """

    _PERIOD_S: float = 0.08      # 80 ms — below T_CheckCamGen
    _BASE_SPEED_MPS: float = 10.0  # ~36 km/h
    _EARTH_R: float = 6_371_000.0

    def __init__(self, start_lat: float, start_lon: float) -> None:
        from flexstack.utils.location_service import LocationService
        # Reuse the callbacks list from LocationService without inheriting fully
        self._callbacks: list = []
        self._lat = start_lat
        self._lon = start_lon
        self._heading = random.uniform(0.0, 360.0)
        self._speed = self._BASE_SPEED_MPS
        self.stop_event = __import__('threading').Event()
        self.location_service_thread = __import__('threading').Thread(
            target=self._run, daemon=True
        )
        self.location_service_thread.start()

    def add_callback(self, callback) -> None:
        self._callbacks.append(callback)

    def _send(self, tpv: dict) -> None:
        for cb in self._callbacks:
            cb(tpv)

    def _step(self) -> None:
        """Advance the simulated position by one time step."""
        dt = self._PERIOD_S

        # Heading: random signed change guaranteed to exceed the 4 deg threshold
        delta = random.uniform(5.0, 15.0) * random.choice((-1, 1))
        self._heading = (self._heading + delta) % 360.0

        # Speed: small random walk within [5, 20] m/s
        self._speed = max(5.0, min(20.0, self._speed + random.uniform(-0.5, 0.5)))

        # Position update (flat-Earth approximation; step sizes are < 2 m)
        d = self._speed * dt
        heading_r = math.radians(self._heading)
        lat_r = math.radians(self._lat)
        self._lat += math.degrees(d * math.cos(heading_r) / self._EARTH_R)
        self._lon += math.degrees(
            d * math.sin(heading_r) / (self._EARTH_R * math.cos(lat_r))
        )

    def _tpv(self) -> dict:
        ts = datetime.datetime.now(datetime.timezone.utc).isoformat()[:-9] + "Z"
        return {
            "class": "TPV",
            "device": "/dev/ttyACM0",
            "mode": 3,
            "time": ts,
            "ept": 0.005,
            "lat": self._lat,
            "lon": self._lon,
            "alt": 0.0,
            "epx": 1.0,
            "epy": 1.0,
            "epv": 5.0,
            "track": self._heading,
            "speed": self._speed,
            "climb": 0.0,
            "eps": 0.01,
        }

    def _run(self) -> None:
        while not self.stop_event.is_set():
            self._step()
            self._send(self._tpv())
            time.sleep(self._PERIOD_S)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    """
    Run the secured CAM sender/receiver loop.

    Parses the ``--at {1,2}`` command-line argument to select which Authorization
    Ticket this station uses for signing.  Sets up the full ITS-S stack (location
    service, GN router with security, BTP router, LDM and CA Basic Service) and then
    blocks, sending a CAM every second and printing any received CAMs from the peer
    station until a ``KeyboardInterrupt`` is raised.
    """
    parser = argparse.ArgumentParser(
        description="Secured CAM sender/receiver (select the station\'s AT via --at N)"
    )
    parser.add_argument(
        "--at",
        type=_positive_int,
        required=True,
        help="Authorization Ticket at<N>.cert / at<N>.pem this station signs with "
             "(generate_certificate_chain.py --ats / --extend issues more)",
    )
    args = parser.parse_args()

    print(f"Starting station with AT{args.at}...")
    sign_service, verify_service = build_security_stack(args.at)

    # Instantiate a moving location service that drives condition-1 at 10 Hz
    location_service = _RandomTrajectoryLocationService(
        start_lat=POSITION_COORDINATES[0],
        start_lon=POSITION_COORDINATES[1],
    )

    # PoTi entity of the station (ETSI EN 302 890-2): the simulated trajectory reaches it
    # as gpsd TPV reports (TpvSource), as a real receiver would; every service takes
    # its states.
    geometry = StationGeometry(StationType.PASSENGER_CAR, 4.5, 1.8, (0.0, 0.0, 0.0))
    geometry = geometry.evolve(antenna=(*geometry.reference_in_box(), 0.0))
    poti = Poti(geometry, SystemClock())
    tpv_source = TpvSource()

    def tpv_to_poti(tpv: dict) -> None:
        measurement = tpv_source.report(tpv)
        if isinstance(measurement, PositionMeasurement):
            poti.update(measurement)

    location_service.add_callback(tpv_to_poti)

    # Instantiate a GN router with security enabled
    mib = MIB(
        itsGnIfType=GnIfType.ITS_G5,
        itsGnLocalGnAddr=GNAddress(
            m=M.GN_MULTICAST,
            st=ST.CYCLIST,
            mid=MID(MAC_ADDRESS),
        ),
        itsGnSecurity=GnSecurity.ENABLED,
    )
    gn_router = GNRouter(
        mib=mib,
        sign_service=sign_service,
        verify_service=verify_service,
    )
    poti.add_callback(gn_router.update_from_poti_state)

    # Instantiate a BTP router
    btp_router = BTPRouter(gn_router)
    gn_router.register_indication_callback(btp_router.btp_data_indication)

    # Instantiate a Local Dynamic Map (LDM)
    ldm_location = Location.initializer(
        latitude=int(POSITION_COORDINATES[0] * 10 ** 7),
        longitude=int(POSITION_COORDINATES[1] * 10 ** 7),
    )

    ldm_area = GeometricArea(
        circle=Circle(radius=5000),
        rectangle=None,
        ellipse=None,
    )
    ldm_factory = LDMFactory()
    ldm = ldm_factory.create_ldm(
        ldm_location,
        ldm_maintenance_type="Reactive",
        ldm_service_type="Reactive",
        ldm_database_type="Dictionary",
    )

    # Subscribe to LDM to print received CAMs
    register_resp: RegisterDataConsumerResp = ldm.if_ldm_4.register_data_consumer(
        RegisterDataConsumerReq(
            application_id=CAM,
            access_permisions=(AccessPermission.CAM,),
            area_of_interest=ldm_area,
        )
    )
    if register_resp.result == 2:
        sys.exit(1)

    def ldm_subscription_callback(data: RequestDataObjectsResp) -> None:
        print(
            f'Received CAM from: {data.data_objects[0]["dataObject"]["header"]["stationId"]}'
        )

    subscribe_resp: SubscribeDataObjectsResp = ldm.if_ldm_4.subscribe_data_consumer(
        SubscribeDataobjectsReq(
            application_id=CAM,
            data_object_type=(CAM,),
            priority=1,
            filter=Filter(
                filter_statement_1=FilterStatement(
                    "header.stationId",
                    ComparisonOperators.NOT_EQUAL,
                    STATION_ID,
                )
            ),
            notify_time=TimestampIts(0),
            multiplicity=1,
            order=(
                OrderTupleValue(
                    attribute="cam.generationDeltaTime",
                    ordering_direction=OrderingDirection.ASCENDING,
                ),
            ),
        ),
        ldm_subscription_callback,
    )
    if subscribe_resp.result != SubscribeDataobjectsResult.SUCCESSFUL:
        sys.exit(1)

    # Instantiate a CA Basic Service
    vehicle_data = VehicleData(
        station_id=STATION_ID,
        station_type=5,
        drive_direction="forward",
        vehicle_length={
            "vehicleLengthValue": 1023,
            "vehicleLengthConfidenceIndication": "unavailable",
        },
        vehicle_width=62,
    )
    ca_basic_service = CooperativeAwarenessBasicService(
        btp_router=btp_router,
        vehicle_data=vehicle_data,
        ldm=ldm,
    )
    poti.add_callback(ca_basic_service.cam_transmission_management.poti_callback)

    # Instantiate a Link Layer and start the main loop
    btp_router.freeze_callbacks()
    link_layer = RawLinkLayer(
        "lo", MAC_ADDRESS, receive_callback=gn_router.gn_data_indicate
    )
    gn_router.link_layer = link_layer
    # ETSI TS 103 836-4-2 clause 6.1: over ITS-G5 the MID is the interface MAC address
    if not gn_router.media_dependent_address_ok():
        raise SystemExit("itsGnLocalGnAddr MID must be the MAC address of the link layer")
    ca_basic_service.start()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("Exiting...")

    ca_basic_service.stop()
    location_service.stop_event.set()
    location_service.location_service_thread.join()
    link_layer.sock.close()


if __name__ == "__main__":
    main()
