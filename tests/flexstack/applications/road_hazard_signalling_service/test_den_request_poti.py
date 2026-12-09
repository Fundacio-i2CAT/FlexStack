"""
DENM request from the PoTi entity, ETSI EN 302 890-2 V2.1.1 5.5.5. Mirrors
tp_poti_sap_09_denm_from_poti_state of rustflexstack denm_transmission.rs.
"""

import unittest

from flexstack.applications.road_hazard_signalling_service.service_access_point import DENRequest
from flexstack.facilities.decentralized_environmental_notification_service.denm_transmission_management import (
    DecentralizedEnvironmentalNotificationMessage)
from flexstack.facilities.poti import (ItsTimestamp, KinematicState, PosConfidenceEllipse,
                                       StateConfidence, StationType)


def state() -> KinematicState:
    t = ItsTimestamp.parse_iso8601_utc("2026-11-30T10:00:00.250Z")
    return KinematicState(
        timestamp=t, measured_at=t, station_type=StationType.PASSENGER_CAR,
        latitude_deg=41.3851, longitude_deg=2.1734, altitude_m=52.3,
        horizontal_speed_mps=13.89, heading_deg=90.0,
        confidence=StateConfidence(PosConfidenceEllipse(3.2, 1.0, 30.0), 3.0, 0.3, 1.5))


class TestDenRequestFromPoti(unittest.TestCase):

    def test_tp_poti_sap_09_denm_from_poti_state(self):
        """
        A DENM request from the PoTi state: event position, detection time and 95 %
        confidences of the state (ETSI EN 302 890-2 5.5.5).
        """
        s = state()
        request = DENRequest.from_poti(s, rhs_cause_code="emergencyVehicleApproaching95",
                                       rhs_subcause_code=1, time_period=10_000)
        self.assertEqual(request.detection_time, s.timestamp.timestamp_its_millis())
        self.assertEqual(request.event_position, {
            "latitude": 413_851_000, "longitude": 21_734_000,
            "positionConfidenceEllipse": {"semiMajorConfidence": 320, "semiMinorConfidence": 100,
                                          "semiMajorOrientation": 300},
            "altitude": {"altitudeValue": 5230, "altitudeConfidence": "alt-005-00"},
        })
        self.assertEqual((request.heading, request.rhs_event_speed), (900, 1389))
        self.assertEqual(request.time_period, 10_000)
        denm = DecentralizedEnvironmentalNotificationMessage()
        denm.fullfill_with_denrequest(request)
        management = denm.denm["denm"]["management"]
        self.assertEqual(management["detectionTime"], s.timestamp.timestamp_its_millis())
        self.assertEqual(management["eventPosition"], request.event_position)

    def test_unavailable_confidence(self):
        s = state().evolve(confidence=StateConfidence(), altitude_m=None)
        position = DENRequest.from_poti(s).event_position
        self.assertEqual(position["positionConfidenceEllipse"]["semiMajorConfidence"], 4095)
        self.assertEqual(position["altitude"], {"altitudeValue": 800_001, "altitudeConfidence": "unavailable"})


if __name__ == "__main__":
    unittest.main()
