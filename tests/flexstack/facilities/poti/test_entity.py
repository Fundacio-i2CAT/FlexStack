"""
The PoTi entity and its gpsd TPV source, ETSI EN 302 890-2 V2.1.1. Mirrors
the tests of rustflexstack::facilities::poti::{entity, source}.
"""

import math
import unittest
from datetime import timedelta

from flexstack.facilities.poti import (AxesUncertainty, ClockAccuracy, ConfidenceLevel,
                                       EllipseUncertainty, GeometryError, ItsTimestamp, NoFix,
                                       PositionMeasurement, Poti, PotiConfig, StationClock,
                                       StationGeometry, StationType, TpvSource, TrailerData,
                                       Unreliability, UnreliabilityKind)
from flexstack.facilities.poti.geodesy import local_tangent_plane
from flexstack.facilities.poti.state import K_1D_95, K_2D_95

#: 2026-10, TAI µs since the ITS epoch.
T0 = 720_000_000_000_000

TPV = {"class": "TPV", "device": "/dev/ttyACM0", "mode": 3, "time": "2026-11-30T10:00:00.250Z",
       "ept": 0.005, "lat": 41.3851, "lon": 2.1734, "altHAE": 52.3, "altMSL": 2.9, "alt": 2.9,
       "epx": 2.0, "epy": 3.0, "epv": 5.0, "track": 90.0, "speed": 13.89, "climb": -0.1,
       "eps": 0.3, "epd": 1.5}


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


def perfect():
    return FakeClock(ClockAccuracy.known(timedelta(0)))


def measurement() -> PositionMeasurement:
    return PositionMeasurement(
        time=ItsTimestamp(T0), latitude_deg=41.3851, longitude_deg=2.1734, altitude_hae_m=52.3,
        speed_mps=10.0, heading_deg=0.0, vertical_speed_mps=0.0,
        horizontal_uncertainty=AxesUncertainty(2.0, 3.0), vertical_uncertainty_m=5.0,
        speed_uncertainty_mps=0.3, heading_uncertainty_deg=1.5,
        level=ConfidenceLevel.PERCENT_95_PER_AXIS)


class TestTpvSource(unittest.TestCase):

    def test_tp_poti_kin_04_05_tpv_mapping(self):
        """
        WGS84 position, height above the ellipsoid, speed / heading / vertical speed from a
        gpsd TPV (ETSI EN 302 890-2 6.1).
        """
        m = TpvSource().report(TPV)
        self.assertEqual(m.time, ItsTimestamp.parse_iso8601_utc("2026-11-30T10:00:00.250Z"))
        self.assertEqual((m.latitude_deg, m.longitude_deg), (41.3851, 2.1734))
        self.assertEqual(m.altitude_hae_m, 52.3, "altHAE, not alt / altMSL")
        self.assertEqual((m.speed_mps, m.heading_deg, m.vertical_speed_mps), (13.89, 90.0, -0.1))
        self.assertEqual(m.horizontal_uncertainty, AxesUncertainty(2.0, 3.0))
        self.assertEqual((m.vertical_uncertainty_m, m.speed_uncertainty_mps,
                          m.heading_uncertainty_deg), (5.0, 0.3, 1.5))
        self.assertIs(m.level, ConfidenceLevel.PERCENT_95_PER_AXIS)
        # Only MSL altitude available: no altitude (6.1 forbids geoid heights).
        msl_only = {"class": "TPV", "mode": 3, "lat": 41.0, "lon": 2.0, "alt": 10.0, "altMSL": 10.0}
        self.assertIsNone(TpvSource().report(msl_only).altitude_hae_m)

    def test_tpv_no_fix_and_other_classes(self):
        self.assertEqual(TpvSource().report({"class": "TPV", "mode": 1}), NoFix())
        self.assertEqual(TpvSource().report({"class": "TPV", "mode": 1, "lat": 41.0, "lon": 2.0}), NoFix())
        self.assertIsNone(TpvSource().report({"class": "SKY", "nSat": 9}))

    def test_tp_poti_kin_06_07_velocity_vector(self):
        """Horizontal speed and heading from the velocity vector (ETSI EN 302 890-2 6.1)."""
        m = PositionMeasurement(None, 41.0, 2.0).with_velocity_enu(3.0, 4.0, -0.5)
        self.assertEqual(m.speed_mps, 5.0)
        self.assertAlmostEqual(m.heading_deg, 36.8698976, places=6)
        self.assertEqual(m.vertical_speed_mps, -0.5)
        west = PositionMeasurement(None, 41.0, 2.0).with_velocity_enu(-1.0, 0.0, 0.0)
        self.assertAlmostEqual(west.heading_deg, 270.0, places=9)
        still = PositionMeasurement(None, 41.0, 2.0).with_velocity_enu(0.0, 0.0, 0.0)
        self.assertEqual((still.speed_mps, still.heading_deg), (0.0, None))


class TestPoti(unittest.TestCase):

    def test_tp_poti_kin_01_02_state_at_one_instant(self):
        """3D position and 2D velocity of reference point 0, all at one instant (6.1)."""
        clock = perfect()
        poti = Poti(car(), clock)
        self.assertIsNone(poti.latest())
        s = poti.update(measurement())
        self.assertEqual(s.timestamp, ItsTimestamp(T0))
        self.assertEqual(s.measured_at, s.timestamp)
        self.assertEqual((s.horizontal_speed_mps, s.heading_deg, s.vertical_speed_mps), (10.0, 0.0, 0.0))
        e, n, _ = local_tangent_plane((41.3851, 2.1734, 0.0), (s.latitude_deg, s.longitude_deg, 0.0))
        self.assertAlmostEqual(e, 0.0, delta=1e-3)
        self.assertAlmostEqual(n, 1.5, delta=1e-3)
        self.assertAlmostEqual(s.altitude_m, 52.3 - 1.4, places=9)
        clock.now_us = T0 + 40_000
        self.assertEqual(poti.update(measurement().evolve(time=None)).timestamp, ItsTimestamp(T0 + 40_000))

    def test_tp_poti_kin_13_unreliable_information(self):
        """
        The state is unreliable without fix, when stale, with a bad clock or beyond the
        confidence limit (ETSI EN 302 890-2 6.1).
        """
        clock = FakeClock(ClockAccuracy.known(timedelta(milliseconds=5)))
        poti = Poti(car(), clock)
        self.assertTrue(poti.update(measurement()).is_reliable())
        poti.report_no_fix()
        self.assertEqual(poti.latest().unreliable, Unreliability(UnreliabilityKind.NO_FIX))
        poti.update(measurement())
        clock.now_us = T0 + 1_500_000
        self.assertEqual(poti.latest().unreliable, Unreliability(UnreliabilityKind.STALE, 1500))
        bad = Poti(car(), FakeClock(ClockAccuracy.known(timedelta(milliseconds=25))))
        self.assertEqual(bad.update(measurement()).unreliable,
                         Unreliability(UnreliabilityKind.CLOCK_ACCURACY))
        limited = Poti(car(), perfect(), PotiConfig(max_horizontal_confidence_m=2.0))
        self.assertEqual(limited.update(measurement()).unreliable,
                         Unreliability(UnreliabilityKind.CONFIDENCE_LIMIT))

    def test_tp_poti_cnf_03_05_06_07_08_confidences_from_inputs(self):
        """
        Confidences kept with the state (5.4.2) and derived from the inputs'
        confidences (6.3.1); position ellipse, vertical, speed and heading at 95 % (6.3.2).
        """
        poti = Poti(car((0.0, 0.0, 1.4)), perfect())
        c = poti.update(measurement()).confidence
        k = K_2D_95 / K_1D_95
        self.assertAlmostEqual(c.horizontal.semi_major_m, 3.0 * k, places=9)
        self.assertAlmostEqual(c.horizontal.semi_minor_m, 2.0 * k, places=9)
        self.assertEqual(c.horizontal.orientation_deg, 0.0)
        self.assertEqual((c.vertical_m, c.speed_mps, c.heading_deg), (5.0, 0.3, 1.5))
        c = poti.update(measurement().evolve(
            level=ConfidenceLevel.ONE_SIGMA,
            horizontal_uncertainty=EllipseUncertainty(1.0, 0.5, -30.0))).confidence
        self.assertAlmostEqual(c.horizontal.semi_major_m, K_2D_95, places=9)
        self.assertAlmostEqual(c.horizontal.orientation_deg, 330.0, places=9)
        self.assertAlmostEqual(c.speed_mps, 0.3 * K_1D_95, places=9)
        c = poti.update(measurement().evolve(horizontal_uncertainty=None,
                                             speed_uncertainty_mps=None)).confidence
        self.assertEqual((c.horizontal, c.speed_mps), (None, None))

    def test_tp_poti_cnf_10_clock_accuracy_in_confidences(self):
        """
        The station clock accuracy enters the confidences: speed x clock error (6.3.4);
        unknown accuracy counts as 20 ms.
        """
        at_ref = car((0.0, 0.0, 1.4))

        def semi_major(accuracy):
            poti = Poti(at_ref, FakeClock(accuracy))
            return poti.update(measurement()).confidence.horizontal.semi_major_m

        base = semi_major(ClockAccuracy.known(timedelta(0)))
        self.assertAlmostEqual(semi_major(ClockAccuracy.known(timedelta(milliseconds=10))) - base,
                               10.0 * 0.010, places=9)
        self.assertAlmostEqual(semi_major(ClockAccuracy.unknown()) - base, 10.0 * 0.020, places=9)

    def test_lever_arm_in_confidence(self):
        """The lever arm of the antenna -> reference shift enters the confidence."""
        base = Poti(car((0.0, 0.0, 1.4)), perfect()).update(measurement()).confidence.horizontal
        shifted = Poti(car(), perfect()).update(measurement()).confidence.horizontal
        self.assertAlmostEqual(shifted.semi_major_m - base.semi_major_m,
                               1.5 * math.radians(1.5), places=9)
        s = Poti(car(), perfect()).update(measurement().evolve(heading_deg=None))
        self.assertEqual((s.latitude_deg, s.longitude_deg), (41.3851, 2.1734))
        self.assertAlmostEqual(s.confidence.horizontal.semi_major_m - base.semi_major_m, 1.5, places=9)

    def test_prediction(self):
        """
        Prediction at another instant (6.1 NOTE 1): moved at constant velocity, confidence
        grown, timestamp set to the instant.
        """
        poti = Poti(car(), perfect())
        s0 = poti.update(measurement())
        t = ItsTimestamp(T0 + 200_000)
        s = poti.state_at(t)
        self.assertEqual((s.timestamp, s.measured_at), (t, s0.timestamp))
        e, n, _ = local_tangent_plane((s0.latitude_deg, s0.longitude_deg, 0.0),
                                      (s.latitude_deg, s.longitude_deg, 0.0))
        self.assertAlmostEqual(e, 0.0, delta=1e-3)
        self.assertAlmostEqual(n, 2.0, delta=1e-3)
        grown = s.confidence.horizontal.semi_major_m - s0.confidence.horizontal.semi_major_m
        # |dt| x (speed confidence + speed x heading confidence): 0,2 x (0,3 + 10 x 1,5 deg).
        self.assertAlmostEqual(grown, 0.2 * (0.3 + 10.0 * math.radians(1.5)), places=9)

    def test_callbacks_receive_updates(self):
        """Provision on trigger: callbacks get every state (5.5.1)."""
        poti = Poti(car(), perfect())
        received = []
        poti.add_callback(received.append)
        s = poti.update(measurement())
        self.assertEqual(received, [s])
        poti.remove_callback(received.append)
        poti.update(measurement())
        self.assertEqual(len(received), 1)

    def test_tp_poti_sap_04_ref_points_in_state(self):
        """The reference points travel with the state (6.2); an invalid geometry is refused."""
        poti = Poti(car().evolve(trailers=[TrailerData.basic(1, 3.0)]), perfect())
        self.assertEqual([p.id for p in poti.update(measurement()).ref_points], [0, 1])
        with self.assertRaises(GeometryError):
            Poti(StationGeometry(StationType.PASSENGER_CAR, -1.0, 1.8), perfect())

    def test_tpv_end_to_end(self):
        """gpsd TPV end to end: the entity consumes the TPV source."""
        tpv = dict(TPV, track=0.0, speed=10.0)
        m = TpvSource().report(tpv)
        clock = perfect()
        clock.now_us = m.time.tai_micros()
        s = Poti(car(), clock).update(m)
        self.assertTrue(s.is_reliable())
        self.assertEqual(s.confidence.horizontal.to_cdd()[2], 0)
        self.assertGreater(s.confidence.horizontal.semi_major_m, 3.0 * 1.249)


if __name__ == "__main__":
    unittest.main()
