from __future__ import annotations
import os
import sys
# Ensure ../src (relative to this file) is on PYTHONPATH so local modules can be imported
_this_dir = os.path.dirname(os.path.abspath(__file__))
_src_dir = os.path.normpath(os.path.join(_this_dir, "..", "src"))
if _src_dir not in sys.path:
    sys.path.insert(0, _src_dir)

import logging
import threading
import time
from flexstack.facilities.poti import (Poti, StaticSource, StationGeometry, StationType,
                                       SystemClock)
from flexstack.linklayer.raw_link_layer import RawLinkLayer
from flexstack.geonet.router import Router as GNRouter
from flexstack.geonet.mib import GnIfType, MIB
from flexstack.geonet.gn_address import GNAddress, M, ST, MID
from flexstack.btp.router import Router as BTPRouter
from flexstack.utils.static_location_service import generate_tpv_dict_with_current_timestamp
from flexstack.facilities.local_dynamic_map.factory import LDMFactory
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
from flexstack.facilities.local_dynamic_map.ldm_constants import CAM, DENM, VAM
from flexstack.facilities.vru_awareness_service.vru_awareness_service import (
    VRUAwarenessService,
)
from flexstack.facilities.vru_awareness_service.vam_transmission_management import (
    DeviceDataProvider,
)
from flexstack.facilities.ca_basic_service.ca_basic_service import (
    CooperativeAwarenessBasicService,
)
from flexstack.facilities.ca_basic_service.cam_transmission_management import (
    VehicleData,
)
from flexstack.facilities.decentralized_environmental_notification_service.den_service import DecentralizedEnvironmentalNotificationService
from flexstack.applications.road_hazard_signalling_service.emergency_vehicle_approaching_service import (
    EmergencyVehicleApproachingService
)
from flexstack.facilities.local_dynamic_map.ldm_classes import ComparisonOperators
import random


logging.basicConfig(level=logging.INFO)


def generate_random_mac_address(locally_administered: bool = True, multicast: bool = False) -> bytes:
    """
    Generate a randomized 6-byte MAC address.

    - locally_administered: if True, sets the locally-administered bit.
    - multicast: if True, sets the multicast bit (otherwise unicast).
    Returns the MAC address as a bytes object.
    """
    octets = [random.randint(0x00, 0xFF) for _ in range(6)]
    # Ensure correct unicast/multicast and locally-administered bits in the first octet:
    # bit0 (LSB) = 1 -> multicast, 0 -> unicast
    # bit1 = 1 -> locally administered, 0 -> globally unique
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


POSITION_COORDINATES = [41.386931, 2.112104]
MAC_ADDRESS = generate_random_mac_address()
STATION_ID = random.randint(1, 2147483647)
SEND_CAMS = True
SEND_VAMS = True
SEND_DENMS = True


def main():
    # Instantiate a Location Service
    # PoTi entity of the station (ETSI EN 302 890-2), fed with the static position every
    # second (StaticSource); every service takes its states.
    geometry = StationGeometry(StationType.PASSENGER_CAR, 4.5, 1.8, (0.0, 0.0, 0.0))
    geometry = geometry.evolve(antenna=(*geometry.reference_in_box(), 0.0))
    poti = Poti(geometry, SystemClock())
    static_source = StaticSource(POSITION_COORDINATES[0], POSITION_COORDINATES[1])
    poti_stop = threading.Event()

    def feed_poti() -> None:
        poti.update(static_source.measure())
        while not poti_stop.wait(1.0):
            poti.update(static_source.measure())

    poti_thread = threading.Thread(target=feed_poti, daemon=True)

    # Instantiate a GN router
    mib = MIB(
        itsGnIfType=GnIfType.ITS_G5,
        itsGnLocalGnAddr=GNAddress(
            m=M.GN_MULTICAST,
            st=ST.CYCLIST,
            mid=MID(MAC_ADDRESS),
        ),
    )
    gn_router = GNRouter(mib=mib, sign_service=None)
    poti.add_callback(gn_router.update_from_poti_state)

    # Instantiate a BTP router
    btp_router = BTPRouter(gn_router)
    gn_router.register_indication_callback(btp_router.btp_data_indication)

    # Instantiate a Local Dynamic Map (LDM)
    ldm_location = Location.initializer(
        latitude=int(POSITION_COORDINATES[0]*10**7),
        longitude=int(POSITION_COORDINATES[1]*10**7),
    )

    ldm_area = GeometricArea(
        circle=Circle(
            radius=5000,  # 5 km radius
        ),
        rectangle=None,
        ellipse=None,
    )
    ldm = LDMFactory()
    ldm = ldm.create_ldm(
        ldm_location,
        ldm_maintenance_type="Reactive",
        ldm_service_type="Reactive",
        ldm_database_type="Dictionary",
    )

    # Subscribe to LDM
    register_data_consumer_reponse: RegisterDataConsumerResp = (
        ldm.if_ldm_4.register_data_consumer(
            RegisterDataConsumerReq(
                application_id=CAM,
                access_permisions=(AccessPermission.CAM,
                                   AccessPermission.VAM, AccessPermission.DENM),
                area_of_interest=ldm_area,
            )
        )
    )
    if register_data_consumer_reponse.result == 2:
        exit(1)

    def cam_ldm_subscription_callback(data: RequestDataObjectsResp) -> None:
        print(
            f'Notified CAM from : {data.data_objects[0]["dataObject"]["header"]["stationId"]}')

    subscribe_data_consumer_response: SubscribeDataObjectsResp = (
        ldm.if_ldm_4.subscribe_data_consumer(
            SubscribeDataobjectsReq(
                application_id=CAM,
                data_object_type=(CAM,),
                priority=1,
                filter=Filter(filter_statement_1=FilterStatement("header.stationId",
                                                                 ComparisonOperators.NOT_EQUAL,
                                                                 STATION_ID)),
                notify_time=TimestampIts(0),
                multiplicity=1,
                order=(OrderTupleValue(attribute="utc_timestamp",
                                       ordering_direction=OrderingDirection.DESCENDING),),
            ),
            cam_ldm_subscription_callback,
        )
    )
    if subscribe_data_consumer_response.result != SubscribeDataobjectsResult.SUCCESSFUL:
        print("Failed to subscribe to CAM data consumer.")
        exit(1)

    def vam_ldm_subscription_callback(data: RequestDataObjectsResp) -> None:
        print(
            f'Notified VAM from : {data.data_objects[0]["dataObject"]["header"]["stationId"]}')

    subscribe_data_consumer_response: SubscribeDataObjectsResp = (
        ldm.if_ldm_4.subscribe_data_consumer(
            SubscribeDataobjectsReq(
                application_id=CAM,
                data_object_type=(VAM,),
                priority=1,
                filter=Filter(filter_statement_1=FilterStatement("header.stationId",
                                                                 ComparisonOperators.NOT_EQUAL,
                                                                 STATION_ID)),
                notify_time=TimestampIts(0),
                multiplicity=1,
                order=(OrderTupleValue(attribute="utc_timestamp",
                                       ordering_direction=OrderingDirection.DESCENDING),),
            ),
            vam_ldm_subscription_callback,
        )
    )
    if subscribe_data_consumer_response.result != SubscribeDataobjectsResult.SUCCESSFUL:
        print("Failed to subscribe to VAM data consumer.")
        print(subscribe_data_consumer_response.result)
        exit(1)

    def denm_ldm_subscription_callback(data: RequestDataObjectsResp) -> None:
        print(
            f'[LDM]Notified DENM from : {data.data_objects[0]["dataObject"]["header"]["stationId"]}')
        print(len(data.data_objects))

    subscribe_data_consumer_response: SubscribeDataObjectsResp = (
        ldm.if_ldm_4.subscribe_data_consumer(
            SubscribeDataobjectsReq(
                application_id=CAM,
                data_object_type=(DENM,),
                priority=1,
                filter=Filter(filter_statement_1=FilterStatement("header.stationId",
                                                                 ComparisonOperators.NOT_EQUAL,
                                                                 STATION_ID)),
                notify_time=TimestampIts(0),
                multiplicity=1,
                order=(OrderTupleValue(attribute="header.stationId",
                                       ordering_direction=OrderingDirection.DESCENDING),),
            ),
            denm_ldm_subscription_callback,
        )
    )
    if subscribe_data_consumer_response.result != SubscribeDataobjectsResult.SUCCESSFUL:
        print("Failed to subscribe to DENM data consumer.")
        exit(1)
    # Instantiate a CA Basic Service
    vehicle_data = VehicleData(
        station_id=STATION_ID,  # Station Id of the ITS PDU Header
        # Station Type as specified in ETSI TS 102 894-2 V2.3.1 (2024-08)
        station_type=5,
        drive_direction="forward",
        vehicle_length={
            # as specified in ETSI TS 102 894-2 V2.3.1 (2024-08)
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
    vru_awareness_service = VRUAwarenessService(
        btp_router=btp_router,
        device_data_provider=DeviceDataProvider(
            station_id=STATION_ID,
            station_type=5
        ),
        ldm=ldm,
    )
    den_service = DecentralizedEnvironmentalNotificationService(
        btp_router=btp_router, vehicle_data=vehicle_data, ldm=ldm)
    # PoTi → DEN keep-alive forwarding position and trajectory (DENM traces)
    poti.add_callback(den_service.set_ego_position_from_poti)
    if SEND_DENMS:
        emergency_vehicle_approaching_service = EmergencyVehicleApproachingService(
            den_service=den_service,
            duration=10000,
        )
        emergency_vehicle_approaching_service.trigger_denm_sending(generate_tpv_dict_with_current_timestamp(
            POSITION_COORDINATES[0], POSITION_COORDINATES[1]
        ))

    if SEND_CAMS:
        poti.add_callback(ca_basic_service.cam_transmission_management.poti_callback)
        ca_basic_service.start()
    if SEND_VAMS:
        poti.add_callback(vru_awareness_service.vam_transmission_management.poti_callback)
    poti_thread.start()

    # Instantiate a Link Layer
    btp_router.freeze_callbacks()
    link_layer = RawLinkLayer(
        "lo", MAC_ADDRESS, receive_callback=gn_router.gn_data_indicate
    )

    gn_router.link_layer = link_layer
    # ETSI TS 103 836-4-2 clause 6.1: over ITS-G5 the MID is the interface MAC address
    if not gn_router.media_dependent_address_ok():
        raise SystemExit("itsGnLocalGnAddr MID must be the MAC address of the link layer")
    print("Press Ctrl+C to stop the program.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("Exiting...")

    if SEND_CAMS:
        ca_basic_service.stop()
    poti_stop.set()
    poti_thread.join()
    link_layer.sock.close()

if __name__ == "__main__":
    main()
