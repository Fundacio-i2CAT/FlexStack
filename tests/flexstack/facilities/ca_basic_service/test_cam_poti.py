"""
CAM content from the PoTi entity, ETSI EN 302 890-2 V2.1.1 5.5.5. Mirrors the tests of
rustflexstack::facilities::ca_basic_service::cam_poti.
"""

import unittest
from unittest.mock import MagicMock

from flexstack.facilities.ca_basic_service.cam_poti import (ALTITUDE_CONFIDENCE_NAMES,
                                                            apply_poti_state, tpv_of)
from flexstack.facilities.ca_basic_service.cam_transmission_management import (
    CAMTransmissionManagement, CooperativeAwarenessMessage, VehicleData)
from flexstack.facilities.poti import (Curvature, DriveDirection, Dynamics, ItsTimestamp,
                                       KinematicState, Motion, MotionConfidence,
                                       PosConfidenceEllipse, StateConfidence, StationType)
from flexstack.facilities.ca_basic_service.cam_coder import CAMCoder
from flexstack.facilities.poti import units


def state(**changes) -> KinematicState:
    t = ItsTimestamp.parse_iso8601_utc("2026-11-30T10:00:00.250Z")
    s = KinematicState(
        timestamp=t, measured_at=t, station_type=StationType.PASSENGER_CAR,
        latitude_deg=41.3851, longitude_deg=2.1734, altitude_m=52.3,
        horizontal_speed_mps=13.89, vertical_speed_mps=0.0, heading_deg=90.0,
        confidence=StateConfidence(PosConfidenceEllipse(3.211, 1.0, 30.0), 3.0, 0.3, 1.5))
    return s.evolve(**changes)


def white_cam() -> dict:
    return CooperativeAwarenessMessage.generate_white_cam_static()


class TestCamPoti(unittest.TestCase):

    def test_tp_poti_sap_01_cam_from_poti_state(self):
        """
        The CAM carries the PoTi position, time and 95 % confidences in CDD units
        (ETSI EN 302 890-2 5.5.5, 6.3.2).
        """
        s = state()
        cam = white_cam()
        apply_poti_state(cam, s)
        self.assertEqual(cam["cam"]["generationDeltaTime"], s.timestamp.generation_delta_time())
        r = cam["cam"]["camParameters"]["basicContainer"]["referencePosition"]
        self.assertEqual((r["latitude"], r["longitude"]), (413_851_000, 21_734_000))
        e = r["positionConfidenceEllipse"]
        self.assertEqual((e["semiMajorAxisLength"], e["semiMinorAxisLength"],
                          e["semiMajorAxisOrientation"]), (322, 100, 300))
        self.assertEqual(r["altitude"], {"altitudeValue": 5230, "altitudeConfidence": "alt-005-00"})
        hf = cam["cam"]["camParameters"]["highFrequencyContainer"][1]
        self.assertEqual(hf["heading"], {"headingValue": 900, "headingConfidence": 15})
        self.assertEqual(hf["speed"], {"speedValue": 1389, "speedConfidence": 30})

    def test_tp_poti_sap_01_cam_release_2_quantities(self):
        """
        Release 2 quantities of the state in the high-frequency container (ETSI EN 302 890-2
        6.1, 6.3.2.5); quantities the state lacks keep the CAM's values.
        """
        cam = white_cam()
        before = dict(cam["cam"]["camParameters"]["highFrequencyContainer"][1])
        apply_poti_state(cam, state())
        hf = cam["cam"]["camParameters"]["highFrequencyContainer"][1]
        for key in ("curvature", "yawRate", "driveDirection", "longitudinalAcceleration"):
            self.assertEqual(hf[key], before[key])
        s = state(motion=Motion(
            drive_direction=DriveDirection.BACKWARD,
            curvature=Curvature(-0.004, True),
            dynamics=Dynamics(yaw_rate_dps=-3.21, longitudinal_acceleration_mps2=-2.05,
                              lateral_acceleration_mps2=0.31),
            confidence=MotionConfidence(curvature_per_m=0.001, yaw_rate_dps=0.5,
                                        longitudinal_acceleration_mps2=0.2)))
        apply_poti_state(cam, s)
        hf = cam["cam"]["camParameters"]["highFrequencyContainer"][1]
        self.assertEqual(hf["driveDirection"], "backward")
        self.assertEqual(hf["curvature"], {"curvatureValue": -40,
                                           "curvatureConfidence": "onePerMeter-0-002"})
        self.assertEqual(hf["curvatureCalculationMode"], "yawRateUsed")
        self.assertEqual(hf["yawRate"], {"yawRateValue": -321, "yawRateConfidence": "degSec-001-00"})
        self.assertEqual(hf["longitudinalAcceleration"], {"value": -20, "confidence": 2})
        self.assertEqual(hf["lateralAcceleration"], {"value": 4, "confidence": 102})
        self.assertNotIn("verticalAcceleration", hf)
        # The CAM still encodes.
        self.assertTrue(CAMCoder().encode(cam))

    def test_tp_poti_sap_03_ellipse_complete_or_unavailable(self):
        """
        The horizontal confidence goes out complete (semi-major, semi-minor and
        orientation) or entirely unavailable (ETSI EN 302 890-2 Tables 1 and 4).
        """
        def ellipse(s):
            cam = white_cam()
            apply_poti_state(cam, s)
            e = cam["cam"]["camParameters"]["basicContainer"]["referencePosition"][
                "positionConfidenceEllipse"]
            return (e["semiMajorAxisLength"], e["semiMinorAxisLength"],
                    e["semiMajorAxisOrientation"])

        major, minor, orientation = ellipse(state())
        self.assertLess(major, units.SEMI_AXIS_LENGTH_OUT_OF_RANGE)
        self.assertLess(minor, units.SEMI_AXIS_LENGTH_OUT_OF_RANGE)
        self.assertLess(orientation, 3600)
        self.assertEqual(ellipse(state(confidence=StateConfidence())),
                         (units.SEMI_AXIS_LENGTH_UNAVAILABLE, units.SEMI_AXIS_LENGTH_UNAVAILABLE,
                          units.ANGLE_UNAVAILABLE))

    def test_unavailable_quantities(self):
        """Unavailable PoTi quantities become the CDD "unavailable" codes."""
        s = state(confidence=StateConfidence(), altitude_m=None, heading_deg=None,
                  horizontal_speed_mps=None)
        cam = white_cam()
        apply_poti_state(cam, s)
        r = cam["cam"]["camParameters"]["basicContainer"]["referencePosition"]
        self.assertEqual(r["positionConfidenceEllipse"]["semiMajorAxisLength"], 4095)
        self.assertEqual(r["positionConfidenceEllipse"]["semiMajorAxisOrientation"], 3601)
        self.assertEqual(r["altitude"], {"altitudeValue": 800_001, "altitudeConfidence": "unavailable"})
        hf = cam["cam"]["camParameters"]["highFrequencyContainer"][1]
        self.assertEqual(hf["heading"], {"headingValue": 3601, "headingConfidence": 127})
        self.assertEqual(hf["speed"], {"speedValue": 16_383, "speedConfidence": 127})
        self.assertEqual(len(ALTITUDE_CONFIDENCE_NAMES), 16)
        self.assertEqual(ALTITUDE_CONFIDENCE_NAMES[units.ALTITUDE_CONFIDENCE_OUT_OF_RANGE], "outOfRange")

    def test_transmission_from_poti_state(self):
        """
        The transmission management builds CAMs from PoTi states (poti_callback), with
        the state's confidences and time; the deprecated TPV input sends no confidences.
        """
        cam_coder = MagicMock()
        cam_coder.encode.return_value = b"\x00" * 10
        ctm = CAMTransmissionManagement(MagicMock(), cam_coder,
                                        VehicleData(station_id=1, station_type=5))
        s = state()
        ctm.poti_callback(s)
        ctm._evaluate_and_maybe_send()  # pylint: disable=protected-access
        sent = cam_coder.encode.call_args[0][0]
        self.assertEqual(sent["cam"]["generationDeltaTime"], s.timestamp.generation_delta_time())
        r = sent["cam"]["camParameters"]["basicContainer"]["referencePosition"]
        self.assertEqual(r["positionConfidenceEllipse"]["semiMajorAxisLength"], 322)
        # Deprecated input: no confidences from the PoTi state.
        ctm.location_service_callback(tpv_of(s))
        self.assertIsNone(ctm._current_state)  # pylint: disable=protected-access
        ctm._generate_and_send_cam(tpv_of(s), 0, condition=1)  # pylint: disable=protected-access
        legacy = cam_coder.encode.call_args[0][0]
        r = legacy["cam"]["camParameters"]["basicContainer"]["referencePosition"]
        self.assertEqual(r["positionConfidenceEllipse"]["semiMajorAxisLength"], 4095)

    def test_tpv_view_of_state(self):
        s = state()
        tpv = tpv_of(s)
        self.assertEqual((tpv["lat"], tpv["lon"], tpv["altHAE"]), (41.3851, 2.1734, 52.3))
        self.assertEqual((tpv["speed"], tpv["track"]), (13.89, 90.0))
        self.assertEqual(tpv["time"], "2026-11-30T10:00:00.250Z")
        self.assertNotIn("altHAE", tpv_of(state(altitude_m=None)))


if __name__ == "__main__":
    unittest.main()
