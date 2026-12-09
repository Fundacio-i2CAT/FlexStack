"""
VAM content from the PoTi entity, ETSI EN 302 890-2 V2.1.1 5.5.5. Mirrors the tests of
rustflexstack::facilities::vru_awareness_service::vam_poti.
"""

import unittest
from unittest.mock import MagicMock

from flexstack.facilities.poti import (Attitude, Curvature, Dynamics, ItsTimestamp,
                                       KinematicState, Motion, MotionConfidence,
                                       PosConfidenceEllipse, StateConfidence, StationType, units)
from flexstack.facilities.vru_awareness_service.vam_coder import VAMCoder
from flexstack.facilities.vru_awareness_service.vam_poti import apply_poti_state
from flexstack.facilities.vru_awareness_service.vam_transmission_management import (
    DeviceDataProvider, VAMMessage, VAMTransmissionManagement)


def state() -> KinematicState:
    t = ItsTimestamp.parse_iso8601_utc("2026-11-30T10:00:00.250Z")
    return KinematicState(
        timestamp=t, measured_at=t, station_type=StationType.PEDESTRIAN,
        latitude_deg=41.3851, longitude_deg=2.1734, altitude_m=52.3,
        horizontal_speed_mps=1.4, vertical_speed_mps=0.0, heading_deg=270.0,
        confidence=StateConfidence(PosConfidenceEllipse(4.0, 2.5, 0.0), 6.0, 0.2, 10.0))


class TestVamPoti(unittest.TestCase):

    def test_tp_poti_sap_01_vam_from_poti_state(self):
        """
        The VAM carries the PoTi position, time and 95 % confidences in CDD units
        (ETSI EN 302 890-2 5.5.5, 6.3.2).
        """
        s = state()
        vam = VAMMessage().vam
        apply_poti_state(vam, s)
        self.assertEqual(vam["vam"]["generationDeltaTime"], s.timestamp.generation_delta_time())
        r = vam["vam"]["vamParameters"]["basicContainer"]["referencePosition"]
        self.assertEqual((r["latitude"], r["longitude"]), (413_851_000, 21_734_000))
        self.assertEqual(r["positionConfidenceEllipse"], {
            "semiMajorAxisLength": 400, "semiMinorAxisLength": 250, "semiMajorAxisOrientation": 0})
        self.assertEqual(r["altitude"], {"altitudeValue": 5230, "altitudeConfidence": "alt-010-00"})
        hf = vam["vam"]["vamParameters"]["vruHighFrequencyContainer"]
        self.assertEqual(hf["heading"], {"value": 2700, "confidence": 100})
        self.assertEqual(hf["speed"], {"speedValue": 140, "speedConfidence": 20})

    def test_tp_poti_sap_01_vam_release_2_quantities(self):
        """
        Release 2 quantities of the state in the VRU high-frequency container (ETSI EN 302 890-2
        6.1, 6.3.2.5); those the state lacks keep the VAM's.
        """
        vam = VAMMessage().vam
        hf = vam["vam"]["vamParameters"]["vruHighFrequencyContainer"]
        before = dict(hf)
        apply_poti_state(vam, state())
        for key in ("longitudinalAcceleration", "yawRate", "curvature", "orientation"):
            self.assertEqual(hf.get(key), before.get(key))
        s = state().evolve(motion=Motion(
            dynamics=Dynamics(longitudinal_acceleration_mps2=0.55, lateral_acceleration_mps2=-0.31,
                              yaw_rate_dps=12.5),
            curvature=Curvature(0.2, False),
            attitude=Attitude(265.0, None, -8.0),
            confidence=MotionConfidence(longitudinal_acceleration_mps2=0.2, yaw_rate_dps=2.0,
                                        curvature_per_m=0.05, yaw_deg=5.0, roll_deg=1.0)))
        apply_poti_state(vam, s)
        self.assertEqual(hf["longitudinalAcceleration"], {
            "longitudinalAccelerationValue": 6, "longitudinalAccelerationConfidence": 2})
        self.assertEqual(hf["lateralAcceleration"], {
            "lateralAccelerationValue": -3, "lateralAccelerationConfidence": 102})
        self.assertNotIn("verticalAcceleration", hf)
        self.assertEqual(hf["yawRate"], {"yawRateValue": 1250, "yawRateConfidence": "degSec-005-00"})
        self.assertEqual(hf["curvature"], {"curvatureValue": 1022,
                                           "curvatureConfidence": "onePerMeter-0-1"})
        self.assertEqual(hf["curvatureCalculationMode"], "yawRateNotUsed")
        self.assertEqual(hf["orientation"], {"value": 2650, "confidence": 50})
        self.assertEqual(hf["rollAngle"], {"value": 3520, "confidence": 10})
        self.assertTrue(VAMCoder().encode(vam))

    def test_cartesian_angle_encoding(self):
        """CartesianAngleValue: up to the next 0,1 degree; negative angles wrap."""
        self.assertEqual(units.cartesian_angle(2.05), 21)
        self.assertEqual(units.cartesian_angle(-2.0), 3580)
        self.assertEqual(units.cartesian_angle(359.99), 0)
        self.assertEqual(units.cartesian_angle(None), units.ANGLE_UNAVAILABLE)

    def test_poti_callback_sends_vam_with_confidences(self):
        """The transmission management builds the first VAM from a PoTi state."""
        vam_coder = MagicMock()
        vam_coder.encode.return_value = b"\x00" * 10
        vtm = VAMTransmissionManagement(MagicMock(), vam_coder,
                                        DeviceDataProvider(station_id=30, station_type=1))
        s = state()
        vtm.poti_callback(s)
        sent = vam_coder.encode.call_args[0][0]
        self.assertEqual(sent["vam"]["generationDeltaTime"], s.timestamp.generation_delta_time())
        ellipse = sent["vam"]["vamParameters"]["basicContainer"]["referencePosition"][
            "positionConfidenceEllipse"]
        self.assertEqual(ellipse["semiMajorAxisLength"], 400)


if __name__ == "__main__":
    unittest.main()
