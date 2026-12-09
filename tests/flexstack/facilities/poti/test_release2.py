"""
PoTi release 2 functions, ETSI EN 302 890-2 V2.1.1. Mirrors the release 2
tests of rustflexstack::facilities::poti::{entity, units, geodesy, time, source}.
"""

import math
import time as _host_time
import unittest
from datetime import timedelta

from flexstack.facilities.poti import (Attitude, AxesUncertainty, ClockAccuracy,
                                       ConfidenceLevel, DeltaPosition,
                                       DriveDirection, Dynamics, GnssClock, GnssClockConfig,
                                       ItsTimestamp, KinematicState,
                                       MAX_DEAD_RECKONING_CONFIDENCE_M, MaxTimeDiff, Motion,
                                       MotionConfidence, MotionMeasurement,
                                       PositionMeasurement, Poti, PotiConfig, StationClock,
                                       StationGeometry, StationType, SyncOutcome, TimeSample,
                                       TpvSource, Unreliability, UnreliabilityKind)
from flexstack.facilities.poti import ChronyClock, chrony_tracking_accuracy, install_gnss_clock, units
from flexstack.utils.time_service import TimeService
from flexstack.facilities.poti.geodesy import (east_north_to_vehicle, from_vehicle_frame,
                                               local_tangent_plane, offset_position,
                                               to_vehicle_frame, vehicle_to_east_north)
from flexstack.facilities.poti.state import K_1D_95

#: 2026-10, TAI us since the ITS epoch.
T0 = 720_000_000_000_000


class FakeClock(StationClock):
    """A settable station clock for tests."""

    def __init__(self, accuracy: ClockAccuracy) -> None:
        self.now_us = T0
        self._accuracy = accuracy

    def now(self) -> ItsTimestamp:
        return ItsTimestamp(self.now_us)

    def accuracy(self) -> ClockAccuracy:
        return self._accuracy


def car(antenna=(-1.5, 0.0, 1.4)):
    return StationGeometry(StationType.PASSENGER_CAR, 4.5, 1.8, antenna)


def at_ref():
    return car((0.0, 0.0, 1.4))


def perfect():
    return FakeClock(ClockAccuracy.known(timedelta(0)))


def at(ms: int) -> ItsTimestamp:
    return ItsTimestamp(T0 + ms * 1_000)


def measurement(**changes) -> PositionMeasurement:
    m = PositionMeasurement(
        time=ItsTimestamp(T0), latitude_deg=41.3851, longitude_deg=2.1734, altitude_hae_m=52.3,
        speed_mps=10.0, heading_deg=0.0, vertical_speed_mps=0.0,
        horizontal_uncertainty=AxesUncertainty(2.0, 3.0), vertical_uncertainty_m=5.0,
        speed_uncertainty_mps=0.3, heading_uncertainty_deg=1.5,
        level=ConfidenceLevel.PERCENT_95_PER_AXIS)
    return m.evolve(**changes)


def north_east_of(origin: KinematicState, s: KinematicState) -> tuple:
    e, n, _ = local_tangent_plane((origin.latitude_deg, origin.longitude_deg, 0.0),
                                  (s.latitude_deg, s.longitude_deg, 0.0))
    return n, e


class TestRelease2Entity(unittest.TestCase):

    def test_tp_poti_kin_08_orientation_is_not_heading(self):
        """
        The vehicle orientation (attitude yaw), not the heading, places reference point
        0; reversing reverses the heading (6.1).
        """
        c = perfect()
        antenna = KinematicState(at(0), at(0), StationType.PASSENGER_CAR, 41.3851, 2.1734)
        # Reversing South: the car points North, the front 1,5 m North of the antenna.
        s = Poti(car(), c).update(measurement(
            heading_deg=180.0, motion=Motion(drive_direction=DriveDirection.BACKWARD)))
        self.assertEqual(s.orientation_deg(), 0.0)
        n, e = north_east_of(antenna, s)
        self.assertAlmostEqual(n, 1.5, delta=1e-3)
        self.assertAlmostEqual(e, 0.0, delta=1e-3)
        # Sliding: heading 20, vehicleOrientationAngle 0: the attitude decides, and its
        # confidence (not the heading's) enters the lever-arm term.
        s = Poti(car(), c).update(measurement(heading_deg=20.0, motion=Motion(
            attitude=Attitude(0.0, 1.0, -0.5), confidence=MotionConfidence(yaw_deg=4.0))))
        n, e = north_east_of(antenna, s)
        self.assertAlmostEqual(n, 1.5, delta=1e-3)
        self.assertAlmostEqual(e, 0.0, delta=1e-3)
        self.assertEqual(s.heading_deg, 20.0)
        self.assertEqual(s.motion.attitude.pitch_deg, 1.0)
        base = Poti(at_ref(), c).update(measurement()).confidence.horizontal
        lever = s.confidence.horizontal.semi_major_m - base.semi_major_m
        self.assertAlmostEqual(lever, 1.5 * math.radians(4.0), delta=1e-9)

    def test_tp_poti_kin_09_10_cnf_09_dynamics(self):
        """
        Accelerations and rotational velocities pass with 95 % confidences (6.1, 6.3.2.5).
        """
        m = measurement(level=ConfidenceLevel.ONE_SIGMA, motion=Motion(
            dynamics=Dynamics(longitudinal_acceleration_mps2=-2.0, lateral_acceleration_mps2=0.5,
                              yaw_rate_dps=3.0, roll_rate_dps=-1.0),
            confidence=MotionConfidence(longitudinal_acceleration_mps2=0.1, yaw_rate_dps=0.2)))
        s = Poti(car(), perfect()).update(m)
        d = s.motion.dynamics
        self.assertEqual((d.longitudinal_acceleration_mps2, d.lateral_acceleration_mps2), (-2.0, 0.5))
        self.assertEqual((d.yaw_rate_dps, d.roll_rate_dps, d.pitch_rate_dps), (3.0, -1.0, None))
        c = s.motion.confidence
        self.assertAlmostEqual(c.longitudinal_acceleration_mps2, 0.1 * K_1D_95, delta=1e-12)
        self.assertAlmostEqual(c.yaw_rate_dps, 0.2 * K_1D_95, delta=1e-12)
        self.assertIsNone(c.lateral_acceleration_mps2, "no input confidence: unavailable")

    def test_tp_poti_kin_11_curvature(self):
        """
        Curvature of the reference point's movement, positive left (6.1): from the
        yaw rate, else from the heading change between fixes.
        """
        c = perfect()
        # Yaw rate 0,1 rad/s left at 10 m/s: radius 100 m.
        turning = Motion(dynamics=Dynamics(yaw_rate_dps=math.degrees(0.1)),
                         confidence=MotionConfidence(yaw_rate_dps=0.1))
        s = Poti(car(), c).update(measurement(motion=turning))
        k = s.motion.curvature
        self.assertAlmostEqual(k.per_m, 0.01, delta=1e-12)
        self.assertTrue(k.from_yaw_rate)
        expected = (math.radians(0.1) + 0.01 * 0.3) / 10.0
        self.assertAlmostEqual(s.motion.confidence.curvature_per_m, expected, delta=1e-12)
        # Reversing with the same yaw rate: the path curves to the right.
        k = Poti(car(), c).update(measurement(
            heading_deg=180.0,
            motion=turning.evolve(drive_direction=DriveDirection.BACKWARD))).motion.curvature
        self.assertAlmostEqual(k.per_m, -0.01, delta=1e-12)
        # Without yaw rate: heading -0,05 rad (left) over 5 m, 0,5 s apart.
        poti = Poti(at_ref(), c)
        self.assertIsNone(poti.update(measurement()).motion.curvature, "one fix: no curvature")
        lat, lon = offset_position(41.3851, 2.1734, 0.0, 5.0)
        s = poti.update(measurement(time=at(500), latitude_deg=lat, longitude_deg=lon,
                                    heading_deg=360.0 - math.degrees(0.05)))
        k = s.motion.curvature
        self.assertAlmostEqual(k.per_m, 0.01, delta=1e-6)
        self.assertFalse(k.from_yaw_rate)
        self.assertGreater(s.motion.confidence.curvature_per_m, 0.0)
        # Too slow: no curvature.
        slow = measurement(speed_mps=0.5, motion=Motion(dynamics=Dynamics(yaw_rate_dps=10.0)))
        self.assertIsNone(Poti(car(), c).update(slow).motion.curvature)

    def test_tp_poti_kin_12_dead_reckoning(self):  # pylint: disable=too-many-locals
        """
        Dead reckoning through a fix outage with the motion sensors (6.1),
        turning at the yaw rate; reliable while the confidence stays within its limit (and
        an optional time limit). Without sensors PoTi does not extrapolate: the last state
        is flagged NO_FIX.
        """
        c = perfect()
        poti = Poti(at_ref(), c, PotiConfig(max_dead_reckoning=timedelta(seconds=3)))
        self.assertIsNone(poti.update_motion(MotionMeasurement.odometry(at(0), 10.0)), "no fix yet")
        fix = poti.update(measurement())
        poti.report_no_fix()
        self.assertEqual(poti.latest().unreliable, Unreliability(UnreliabilityKind.NO_FIX),
                         "no extrapolation")
        # 1 s at 10 m/s turning left at 18 deg/s: an arc of radius 10 / (pi / 10).
        c.now_us = T0 + 1_000_000
        odo = MotionMeasurement.odometry(at(1_000), 10.0, 18.0)
        odo = odo.evolve(speed_uncertainty_mps=0.1,
                         motion=odo.motion.evolve(confidence=MotionConfidence(yaw_rate_dps=0.5)))
        s = poti.update_motion(odo)
        r = 10.0 / (math.pi / 10.0)
        n, e = north_east_of(fix, s)
        turn = math.radians(18.0)
        self.assertAlmostEqual(n, r * math.sin(turn), delta=1e-3)
        self.assertAlmostEqual(e, -r * (1.0 - math.cos(turn)), delta=1e-3)
        self.assertAlmostEqual(s.heading_deg, 342.0, delta=1e-9)
        self.assertEqual((s.dead_reckoned_since, s.measured_at), (fix.timestamp, at(1_000)))
        self.assertTrue(s.is_reliable())
        k = s.motion.curvature
        self.assertAlmostEqual(k.per_m, 1.0 / r, delta=1e-9)
        self.assertTrue(k.from_yaw_rate)
        # Confidence: 1 s x (0,1 + 10 x (1,5 + 0,5 x 1) degrees in rad); heading 2 degrees.
        grown = s.confidence.horizontal.semi_major_m - fix.confidence.horizontal.semi_major_m
        self.assertAlmostEqual(grown, 0.1 + 10.0 * math.radians(2.0), delta=1e-9)
        self.assertAlmostEqual(s.confidence.heading_deg, 2.0, delta=1e-9)
        # Beyond max_dead_reckoning (3 s since the fix).
        c.now_us = T0 + 3_500_000
        s = poti.update_motion(MotionMeasurement.odometry(at(3_500), 10.0, 0.0))
        self.assertEqual(s.unreliable, Unreliability(UnreliabilityKind.DEAD_RECKONING_LIMIT,
                                                     duration_ms=3_500))
        # A new fix ends the dead reckoning.
        s = poti.update(measurement(time=at(3_500)))
        self.assertEqual((s.dead_reckoned_since, s.unreliable), (None, None))
        # Default: no time limit, bounded by the confidence (40,93 m). Odometry without
        # yaw rate or speed confidence grows it by 10 + 10 m/s (speed and 1 rad x speed):
        # reliable after 1 s, beyond the limit after 2 s.
        poti = Poti(at_ref(), c)
        start = poti.update(measurement()).confidence.horizontal.semi_major_m
        self.assertLessEqual(start + 20.0, MAX_DEAD_RECKONING_CONFIDENCE_M)
        self.assertGreater(start + 40.0, MAX_DEAD_RECKONING_CONFIDENCE_M)
        c.now_us = T0 + 1_000_000
        s = poti.update_motion(MotionMeasurement.odometry(at(1_000), 10.0))
        self.assertTrue(s.is_reliable(), s.unreliable)
        c.now_us = T0 + 2_000_000
        s = poti.update_motion(MotionMeasurement.odometry(at(2_000), 10.0))
        self.assertEqual(s.unreliable, Unreliability(UnreliabilityKind.DEAD_RECKONING_LIMIT,
                                                     duration_ms=2_000))

    def test_tp_poti_kin_15_validation_after_reactivation(self):
        """
        After a reactivation the state is provided only when validated by consecutive
        consistent fixes (5.4.2 NOTE 2).
        """
        c = perfect()
        not_validated = Unreliability(UnreliabilityKind.NOT_VALIDATED)
        poti = Poti(car(), c)
        poti.update(measurement())
        poti.reactivate()
        self.assertEqual(poti.latest().unreliable, not_validated)

        def fix(ms: int, north_m: float) -> PositionMeasurement:
            lat, lon = offset_position(41.3851, 2.1734, 0.0, north_m)
            return measurement(time=at(ms), latitude_deg=lat, longitude_deg=lon)

        c.now_us = T0 + 100_000
        self.assertEqual(poti.update(fix(100, 1.0)).unreliable, not_validated)
        # A jump of 100 m in 100 ms (receiver still converging): not consistent.
        c.now_us = T0 + 200_000
        self.assertEqual(poti.update(fix(200, 101.0)).unreliable, not_validated)
        # 10 m/s North: consistent with the previous fix.
        c.now_us = T0 + 300_000
        self.assertIsNone(poti.update(fix(300, 102.0)).unreliable)
        # A stale fix does not validate.
        poti = Poti(car(), c)
        poti.reactivate()
        c.now_us = T0 + 5_000_000
        poti.update(fix(0, 0.0))
        self.assertEqual(poti.update(fix(100, 1.0)).unreliable, not_validated)

    def test_tp_poti_sap_02_08_provision_on_request_and_on_trigger(self):
        """
        Applications get the state on request (latest, state_at) and on trigger
        (callbacks, every update), with the same data set: timestamp, position, altitude,
        speed, heading and their confidences (5.5.1, Tables 1 and 4).
        """
        poti = Poti(car(), perfect())
        pushed = []
        poti.add_callback(pushed.append)
        s = poti.update(measurement())
        pulled = poti.latest()
        self.assertEqual(pushed, [s])
        self.assertEqual(pulled, s)
        predicted = poti.state_at(s.timestamp)
        self.assertEqual((predicted.latitude_deg, predicted.longitude_deg),
                         (s.latitude_deg, s.longitude_deg))
        for state in (pushed[0], pulled, predicted):
            self.assertIsNotNone(state.altitude_m)
            self.assertIsNotNone(state.horizontal_speed_mps)
            self.assertIsNotNone(state.heading_deg)
            c = state.confidence
            self.assertTrue(None not in (c.horizontal, c.vertical_m, c.speed_mps, c.heading_deg))

    def test_tp_poti_kin_14_confidences_kept_with_the_state(self):
        """
        Confidences are kept with every kinematic and attitude quantity of the state, also
        when predicted and dead reckoned (5.4.2).
        """
        c = perfect()
        poti = Poti(car(), c)
        s = poti.update(measurement(motion=Motion(
            attitude=Attitude(0.0, 1.0, 0.5),
            dynamics=Dynamics(yaw_rate_dps=2.0, longitudinal_acceleration_mps2=0.3),
            confidence=MotionConfidence(yaw_deg=1.0, pitch_deg=0.5, roll_deg=0.5, yaw_rate_dps=0.1,
                                        longitudinal_acceleration_mps2=0.1))))
        predicted = poti.state_at(at(500))
        c.now_us = T0 + 500_000
        odo = MotionMeasurement.odometry(at(500), 10.0, 2.0)
        odo = odo.evolve(speed_uncertainty_mps=0.1,
                         motion=odo.motion.evolve(confidence=MotionConfidence(yaw_rate_dps=0.1)))
        reckoned = poti.update_motion(odo)
        for state in (s, predicted, reckoned):
            k, mc = state.confidence, state.motion.confidence
            self.assertTrue(None not in (k.horizontal, k.vertical_m, k.speed_mps, k.heading_deg))
            self.assertTrue(None not in (mc.yaw_deg, mc.yaw_rate_dps, mc.curvature_per_m))
        for state in (s, predicted):
            self.assertTrue(None not in (state.motion.confidence.pitch_deg,
                                         state.motion.confidence.roll_deg))
        self.assertGreater(predicted.confidence.horizontal.semi_major_m, s.confidence.horizontal.semi_major_m)
        self.assertGreater(reckoned.confidence.horizontal.semi_major_m, s.confidence.horizontal.semi_major_m)
        self.assertGreater(predicted.motion.confidence.yaw_deg, s.motion.confidence.yaw_deg)

    def test_tp_poti_sap_11_configuration(self):
        """The entity is reconfigured through the management entity (5.5.3)."""
        poti = Poti(car(), perfect())
        self.assertTrue(poti.update(measurement()).is_reliable())
        config = poti.config.evolve(max_horizontal_confidence_m=2.0)
        poti.configure(config)
        self.assertEqual(poti.config, config)
        self.assertEqual(poti.latest().unreliable,
                         Unreliability(UnreliabilityKind.CONFIDENCE_LIMIT))


class TestRelease2Units(unittest.TestCase):

    def test_tp_poti_cnf_09_release_2_encodings(self):
        """Release 2 quantities (6.3.2.5): values and 95 % confidences in CDD units."""
        self.assertEqual(units.yaw_rate_value(12.345), 1235, "<= n x 0,01 deg/s: up")
        self.assertEqual(units.yaw_rate_value(-12.345), -1234)
        self.assertEqual(units.yaw_rate_value(400.0), 32_766)
        self.assertEqual(units.yaw_rate_value(-400.0), -32_766)
        self.assertEqual(units.yaw_rate_value(None), units.YAW_RATE_UNAVAILABLE)
        self.assertEqual(units.yaw_rate_dps(1235), 12.35)
        self.assertEqual(units.yaw_rate_confidence(0.01), 0)
        self.assertEqual(units.yaw_rate_confidence(0.5), 3)
        self.assertEqual(units.yaw_rate_confidence(100.0), 6)
        self.assertEqual(units.yaw_rate_confidence(101.0), units.YAW_RATE_CONFIDENCE_OUT_OF_RANGE)
        self.assertEqual(units.yaw_rate_confidence(None), units.YAW_RATE_CONFIDENCE_UNAVAILABLE)
        self.assertEqual(units.acceleration_value(0.25), 3)
        self.assertEqual(units.acceleration_value(-0.25), -2, "> (n - 1) x 0,1: up")
        self.assertEqual(units.acceleration_value(0.0), 0)
        self.assertEqual(units.acceleration_value(-20.0), -160)
        self.assertEqual(units.acceleration_value(16.0), 160)
        self.assertEqual(units.acceleration_value(None), units.ACCELERATION_UNAVAILABLE)
        self.assertEqual(units.acceleration_mps2(3), 0.3)
        self.assertEqual(units.acceleration_confidence(0.01), 1, "0 is not used")
        self.assertEqual(units.acceleration_confidence(0.35), 4)
        self.assertEqual(units.acceleration_confidence(10.5),
                         units.ACCELERATION_CONFIDENCE_OUT_OF_RANGE)
        self.assertEqual(units.acceleration_confidence(None), units.ACCELERATION_CONFIDENCE_UNAVAILABLE)
        self.assertEqual(units.curvature_value(0.01), 100, "radius 100 m, left")
        self.assertEqual(units.curvature_value(-0.004), -40, "radius 250 m, right")
        self.assertEqual(units.curvature_value(0.0), 0)
        self.assertEqual(units.curvature_value(0.2), 1022)
        self.assertEqual(units.curvature_value(-0.2), -1023)
        self.assertEqual(units.curvature_value(None), units.CURVATURE_UNAVAILABLE)
        self.assertEqual(units.curvature_per_m(100), 0.01)
        self.assertEqual(units.curvature_confidence(0.000_02), 0)
        self.assertEqual(units.curvature_confidence(0.001), 3)
        self.assertEqual(units.curvature_confidence(0.2), units.CURVATURE_CONFIDENCE_OUT_OF_RANGE)
        self.assertEqual(units.curvature_confidence(None), units.CURVATURE_CONFIDENCE_UNAVAILABLE)
        self.assertEqual(units.curvature_calculation_mode(True), 0)
        self.assertEqual(units.curvature_calculation_mode(None), 2)
        self.assertEqual(units.drive_direction(True), 1)

    def test_tp_poti_rel_03_delta_encodings(self):
        """DeltaReferencePosition components (5.4.4)."""
        self.assertEqual(units.delta_latitude_longitude(0.000_123_45), 1235)
        self.assertEqual(units.delta_latitude_longitude(-0.013_107_1), -131_071)
        self.assertEqual(units.delta_latitude_longitude(0.02),
                         units.DELTA_LATITUDE_LONGITUDE_UNAVAILABLE)
        self.assertEqual(units.delta_altitude(1.234), 124)
        self.assertEqual(units.delta_altitude(-200.0), -12_700)
        self.assertEqual(units.delta_altitude(130.0), 12_799)
        self.assertEqual(units.delta_altitude(None), units.DELTA_ALTITUDE_UNAVAILABLE)


class TestRelease2Geodesy(unittest.TestCase):

    def test_tp_poti_rel_03_reference_system_conversion(self):
        """Vehicle frame <-> East / North <-> WGS84, and relative positions (5.4.4)."""
        # Heading East (90): forward is East, left is North.
        e, n = vehicle_to_east_north(10.0, 2.0, 90.0)
        self.assertAlmostEqual(e, 10.0, delta=1e-9)
        self.assertAlmostEqual(n, 2.0, delta=1e-9)
        x, y = east_north_to_vehicle(e, n, 90.0)
        self.assertAlmostEqual(x, 10.0, delta=1e-9)
        self.assertAlmostEqual(y, 2.0, delta=1e-9)
        # Heading North: left is West.
        e, n = vehicle_to_east_north(0.0, 1.0, 0.0)
        self.assertAlmostEqual(e, -1.0, delta=1e-9)
        self.assertAlmostEqual(n, 0.0, delta=1e-9)
        # WGS84 round trip at 30 degrees yaw, 50 m ahead and 5 m to the right.
        origin = (41.3851, 2.1734)
        p = from_vehicle_frame(origin, 30.0, 50.0, -5.0)
        x, y = to_vehicle_frame(origin, 30.0, p)
        self.assertAlmostEqual(x, 50.0, delta=1e-3)
        self.assertAlmostEqual(y, -5.0, delta=1e-3)
        # DeltaReferencePosition, across the antimeridian too.
        d = DeltaPosition.between((41.0, 179.9999, 10.0), (41.0001, -179.9999, 11.5))
        self.assertAlmostEqual(d.delta_latitude_deg, 0.0001, delta=1e-12)
        self.assertAlmostEqual(d.delta_longitude_deg, 0.0002, delta=1e-9)
        self.assertEqual(d.to_cdd(), (1000, 2000, 150))
        self.assertIsNone(DeltaPosition.between((0.0, 0.0, None), (0.0, 0.0, 1.0)).delta_altitude_m)


class TestRelease2Time(unittest.TestCase):

    def test_tp_poti_tim_04_gnss_disciplined_clock(self):  # pylint: disable=too-many-locals
        """
        Station clock synchronised with an external time service, taking its accuracy,
        integrity and reliability into account (5.4.6); the time accuracy is
        estimated (6.1).
        """
        start = 1_767_225_600_000_000  # 2026-01-01T00:00:00Z
        local = [start]
        clock = GnssClock(GnssClockConfig(), local=lambda: local[0])
        # Unsynchronised: the local clock as UTC, accuracy unknown.
        self.assertEqual(clock.accuracy(), ClockAccuracy.unknown())
        its = ItsTimestamp.from_unix_utc_micros(start)
        self.assertEqual(clock.now(), its)

        # The local clock is 300 ms fast; a PPS sample (1 us) corrects it.
        def truth(local_us: int) -> int:
            return its.add_micros(local_us - start).tai_micros() - 300_000

        def sample(local_us: int, uncertainty_us: int, step_us: int = 0) -> TimeSample:
            return TimeSample(ItsTimestamp(truth(local_us) + step_us), local_us,
                              timedelta(microseconds=uncertainty_us))

        self.assertIs(clock.sync(sample(start, 1)), SyncOutcome.ACCEPTED)
        self.assertEqual(clock.now().tai_micros(), truth(start))
        self.assertEqual(clock.accuracy(), ClockAccuracy.known(timedelta(microseconds=1)))
        # Holdover: 50 ppm x 10 s = 500 us more.
        local[0] = start + 10_000_000
        self.assertEqual(clock.now().tai_micros(), truth(start + 10_000_000))
        self.assertEqual(clock.accuracy(), ClockAccuracy.known(timedelta(microseconds=501)))
        self.assertTrue(clock.accuracy().meets(MaxTimeDiff()))
        # Reliability: too uncertain; less accurate than the clock (a TPV fix time).
        self.assertIs(clock.sync(sample(start + 10_000_000, 2_000_000)),
                      SyncOutcome.REJECTED_UNCERTAIN)
        self.assertIs(clock.sync(sample(start + 10_000_000, 250_000)),
                      SyncOutcome.REJECTED_LESS_ACCURATE)
        # Integrity: one sample 1 s off is ignored ...
        self.assertIs(clock.sync(sample(start + 10_000_000, 1, 1_000_000)),
                      SyncOutcome.REJECTED_OUTLIER)
        self.assertEqual(clock.now().tai_micros(), truth(start + 10_000_000))
        # ... a real step is followed after three consistent samples.
        self.assertIs(clock.sync(sample(start + 10_000_001, 1, 1_000_000)),
                      SyncOutcome.REJECTED_OUTLIER)
        self.assertIs(clock.sync(sample(start + 10_000_002, 1, 1_000_000)), SyncOutcome.ACCEPTED)
        self.assertEqual(clock.now().tai_micros(), truth(start + 10_000_000) + 1_000_000)
        # 20 s holdover at 1 000 ppm reaches pPoTiMaxTimeDiff.
        local[0] = start + 30_000_000
        poor = GnssClock(GnssClockConfig(drift_ppm=1_000.0), local=lambda: local[0])
        poor.sync(sample(start + 10_000_000, 1))
        self.assertFalse(poor.accuracy().meets(MaxTimeDiff()))

    def test_tp_poti_tim_04_gpsd_time_samples(self):
        """
        Time samples for the station clock from gpsd PPS and TPV reports (5.4.6),
        in ITS time across a leap second.
        """
        pps = {"class": "PPS", "device": "/dev/pps0", "real_sec": 1767225600, "real_nsec": 0,
               "clock_sec": 1767225600, "clock_nsec": 300123000, "precision": -20}
        s = TpvSource().time_sample(pps, 0)
        self.assertEqual(s.gnss, ItsTimestamp.from_unix_utc_micros(1_767_225_600_000_000))
        self.assertEqual(s.local_unix_us, 1_767_225_600_300_123)
        self.assertEqual(s.uncertainty, timedelta(seconds=2.0 ** -20))
        # A TPV fix epoch: arrival less half the latency bound, +- ept + half the bound.
        tpv = {"class": "TPV", "mode": 3, "time": "2016-12-31T23:59:60.500Z", "ept": 0.005,
               "lat": 41.0, "lon": 2.0}
        s = TpvSource().time_sample(tpv, 1_483_228_801_000_000)
        self.assertEqual(s.gnss, ItsTimestamp.parse_iso8601_utc("2016-12-31T23:59:60.500Z"))
        self.assertEqual(s.local_unix_us, 1_483_228_801_000_000 - 250_000)
        self.assertEqual(s.uncertainty, timedelta(milliseconds=255))
        # The inserted second is counted: 0,5 s before 2017-01-01T00:00:00Z in ITS time.
        midnight = ItsTimestamp.parse_iso8601_utc("2017-01-01T00:00:00Z")
        self.assertEqual(midnight.micros_since(s.gnss), 500_000)
        self.assertIsNone(TpvSource().time_sample(
            {"class": "TPV", "mode": 1, "time": "2026-01-01T00:00:00Z"}, 0))
        self.assertIsNone(TpvSource().time_sample({"class": "SKY"}, 0))

    def test_tp_poti_tim_04_chrony_accuracy(self):
        """
        The chrony accuracy bound from ``chronyc -c tracking`` (5.4.6, one station clock):
        |offset| + dispersion + half the delay; unknown when not synchronised or the layout
        is not the expected one.
        """
        csv = ("50505300,PPS,1,1764583200.123456789,-0.000000250,0.000000100,0.000000300,"
               "-12.345,0.001,0.010,0.000001000,0.000010000,16.0,Normal\n")
        expected = timedelta(seconds=0.000_000_250 + 0.000_010 + 0.000_000_500)
        self.assertEqual(chrony_tracking_accuracy(csv), ClockAccuracy.known(expected))
        self.assertEqual(chrony_tracking_accuracy(csv.replace("Normal", "Not synchronised")),
                         ClockAccuracy.unknown())
        self.assertEqual(chrony_tracking_accuracy("garbage"), ClockAccuracy.unknown())
        reads = []
        clock = ChronyClock(lambda: reads.append(1) or csv, refresh=timedelta(hours=1))
        a = clock.accuracy().error
        self.assertTrue(expected <= a < expected + timedelta(milliseconds=1))
        clock.accuracy()
        self.assertEqual(len(reads), 1, "cached")
        self.assertEqual(ChronyClock(lambda: None).accuracy(), ClockAccuracy.unknown())

    def test_installed_gnss_clock_is_the_stack_time_source(self):
        """
        A GNSS-disciplined clock installed as the one station clock (5.4.6): the stack's
        time source follows the GNSS samples.
        """
        try:
            clock = install_gnss_clock()
            self.assertLess(abs(TimeService.time() - _host_time.time()), 1.0)
            self.assertEqual(clock.accuracy(), ClockAccuracy.unknown())
            local = round(_host_time.time() * 1e6)
            clock.sync(TimeSample(ItsTimestamp.from_unix_utc_micros(local + 3_000_000), local,
                                  timedelta(microseconds=1)))
            self.assertLess(abs(TimeService.time() - (_host_time.time() + 3.0)), 0.1)
            self.assertLess(clock.accuracy().error, timedelta(milliseconds=1))
        finally:
            TimeService.reset_source()
        self.assertLess(abs(TimeService.time() - _host_time.time()), 1.0)

    def test_calibrated_receiver(self):
        """
        A receiver calibrated as 1 sigma, its estimates 1,5 x too small: PoTi gets ep* x 1,5
        at 1 sigma.
        """
        tpv = {"class": "TPV", "mode": 3, "lat": 41.0, "lon": 2.0, "epx": 2.0, "epy": 3.0,
               "epv": 4.0, "eps": 0.2, "epd": 1.0}
        m = TpvSource(ConfidenceLevel.ONE_SIGMA, 1.5).report(tpv)
        self.assertIs(m.level, ConfidenceLevel.ONE_SIGMA)
        self.assertEqual(m.horizontal_uncertainty, AxesUncertainty(3.0, 4.5))
        self.assertEqual((m.vertical_uncertainty_m, m.heading_uncertainty_deg), (6.0, 1.5))
        self.assertAlmostEqual(m.speed_uncertainty_mps, 0.3)
        self.assertIs(TpvSource().confidence_level(), ConfidenceLevel.PERCENT_95_PER_AXIS)


if __name__ == "__main__":
    unittest.main()
