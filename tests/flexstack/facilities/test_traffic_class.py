"""
Configurable GN traffic class of the CA, VRU and DEN services (default TC ID 0;
CAMs 2, pCamTrafficClass of the C2C-CC Basic System Profile; VAMs the class of
the CAMs).

Mirrors the RustFlexstack tests cams_carry_the_configured_traffic_class,
vams_carry_the_configured_traffic_class, denms_carry_the_configured_traffic_class
and traffic_class_default_and_kaf.
"""
import random
import unittest
from unittest.mock import MagicMock

from flexstack.facilities.ca_basic_service.ca_basic_service import CooperativeAwarenessBasicService
from flexstack.facilities.ca_basic_service.cam_transmission_management import (
    P_CAM_TRAFFIC_CLASS_ID,
    CooperativeAwarenessMessage,
)
from flexstack.facilities.decentralized_environmental_notification_service.den_protocol import (
    DENMRequest,
    DENProtocol,
)
from flexstack.facilities.decentralized_environmental_notification_service.denm_coder import (
    DENMCoder,
)
from flexstack.facilities.decentralized_environmental_notification_service.den_service import (
    DecentralizedEnvironmentalNotificationService,
)
from flexstack.facilities.ca_basic_service.cam_transmission_management import VehicleData
from flexstack.facilities.vru_awareness_service.vam_transmission_management import (
    DeviceDataProvider,
    VAMMessage,
)
from flexstack.facilities.vru_awareness_service.vru_awareness_service import VRUAwarenessService
from flexstack.geonet.service_access_point import Area, GeoBroadcastHST, TrafficClass

from .ca_basic_service.test_cam_transmission_management import _make_ctm, _make_vehicle_data

T0 = 600_000_000_000
POSITION = {
    "latitude": 415520000,
    "longitude": 21340000,
    "positionConfidenceEllipse": {"semiMajorConfidence": 4095, "semiMinorConfidence": 4095,
                                  "semiMajorOrientation": 3601},
    "altitude": {"altitudeValue": 800001, "altitudeConfidence": "unavailable"},
}
SITUATION = {"informationQuality": 3, "eventType": {"ccAndScc": ("accident2", 0)}}
LOCATION = {"detectionZonesToEventPosition": [[{"pathPosition": {
    "deltaLatitude": 131072, "deltaLongitude": 131072, "deltaAltitude": 12800}}]]}
AREA = Area(latitude=415520000, longitude=21340000, a=1000, b=0, angle=0)
CODER = DENMCoder()


def request(**kwargs) -> DENMRequest:
    return DENMRequest(POSITION, situation=SITUATION, location=LOCATION, **kwargs)


def station(station_id: int, **kwargs) -> DENProtocol:
    return DENProtocol(station_id, 5, validate=CODER.validate, rng=random.Random(1), **kwargs)


class TestTrafficClass(unittest.TestCase):

    def test_with_tc_id(self):
        self.assertEqual(TrafficClass.with_tc_id(2), TrafficClass(tc_id=2))
        self.assertEqual(TrafficClass.with_tc_id(65).tc_id, 1, "6 bits")

    def test_cams_carry_the_configured_traffic_class(self):
        ctm, btp_router, _, _ = _make_ctm()
        ctm._send_cam(CooperativeAwarenessMessage())  # pylint: disable=protected-access
        # Default: pCamTrafficClass (RS_BSP_292), TC ID 2, encoded 0x02.
        self.assertEqual(P_CAM_TRAFFIC_CLASS_ID, 2)
        self.assertEqual(btp_router.btp_data_request.call_args[0][0].traffic_class,
                         TrafficClass.with_tc_id(2))
        self.assertEqual(btp_router.btp_data_request.call_args[0][0].traffic_class.encode_to_int(), 0x02)
        ctm.set_traffic_class(TrafficClass.with_tc_id(0))
        ctm._send_cam(CooperativeAwarenessMessage())  # pylint: disable=protected-access
        self.assertEqual(btp_router.btp_data_request.call_args[0][0].traffic_class, TrafficClass())
        # The service delegates to its transmission management.
        service = CooperativeAwarenessBasicService(MagicMock(), _make_vehicle_data())
        self.assertEqual(service.traffic_class, TrafficClass.with_tc_id(2))
        service.set_traffic_class(TrafficClass.with_tc_id(3))
        self.assertEqual(service.cam_transmission_management.traffic_class.tc_id, 3)

    def test_vams_carry_the_configured_traffic_class(self):
        btp_router = MagicMock()
        service = VRUAwarenessService(btp_router, DeviceDataProvider(station_id=30, station_type=5),
                                      cluster_support=False)
        service.vam_transmission_management.vam_coder = MagicMock(
            encode=MagicMock(return_value=b"encoded"))
        self.assertEqual(service.traffic_class, TrafficClass.with_tc_id(P_CAM_TRAFFIC_CLASS_ID))
        service.vam_transmission_management.send_next_vam(VAMMessage())
        self.assertEqual(btp_router.btp_data_request.call_args[0][0].traffic_class,
                         TrafficClass.with_tc_id(P_CAM_TRAFFIC_CLASS_ID))
        service.set_traffic_class(TrafficClass.with_tc_id(3))
        service.vam_transmission_management.send_next_vam(VAMMessage())
        self.assertEqual(btp_router.btp_data_request.call_args[0][0].traffic_class,
                         TrafficClass.with_tc_id(3))

    def test_denms_carry_the_configured_traffic_class(self):
        btp_router = MagicMock()
        service = DecentralizedEnvironmentalNotificationService(
            btp_router, VehicleData(station_id=7, station_type=5), start_scheduler=False,
            traffic_class=TrafficClass.with_tc_id(1))
        self.addCleanup(service.stop)
        self.assertEqual(service.traffic_class, TrafficClass.with_tc_id(1))
        service.trigger_denm(request())
        self.assertEqual(btp_router.btp_data_request.call_args[0][0].traffic_class.tc_id, 1)
        service.set_traffic_class(TrafficClass.with_tc_id(3))
        service.trigger_denm(request())
        self.assertEqual(btp_router.btp_data_request.call_args[0][0].traffic_class.tc_id, 3)
        service.trigger_denm(request(traffic_class=TrafficClass.with_tc_id(0)))
        self.assertEqual(btp_router.btp_data_request.call_args[0][0].traffic_class.tc_id, 0,
                         "the request's class wins")

    def test_traffic_class_default_and_kaf(self):
        """Requests without a class get the station default; KAF forwards with the
        received packet's class (the default when unknown)."""
        originator = station(7)
        originator.default_traffic_class = TrafficClass.with_tc_id(1)
        _, out = originator.trigger(request(transmission_interval=100, validity_duration=10), T0)
        self.assertEqual(out[0].traffic_class, TrafficClass.with_tc_id(1))
        _, own = originator.trigger(request(transmission_interval=100, validity_duration=10,
                                            traffic_class=TrafficClass.with_tc_id(0)), T0)
        self.assertEqual(own[0].traffic_class, TrafficClass.with_tc_id(0))

        denm = CODER.decode(CODER.encode(out[0].denm))
        for received, expected in ((TrafficClass.with_tc_id(2), 2), (None, 3)):
            forwarder = station(9, kaf_enabled=True)
            forwarder.default_traffic_class = TrafficClass.with_tc_id(3)
            forwarder.set_ego_position(415520000, 21340000)
            forwarder.receive(denm, T0, area=AREA, area_type=GeoBroadcastHST.GEOBROADCAST_CIRCLE,
                              traffic_class=received)
            forwarded = [o for t in range(T0 + 1, T0 + 1_000) for o in forwarder.tick(t)[0]]
            self.assertTrue(forwarded, "KAF forwards")
            self.assertTrue(all(o.traffic_class.tc_id == expected for o in forwarded))


if __name__ == "__main__":
    unittest.main()
