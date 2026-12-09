"""
PoTi geodesy, CDD units and confidence levels, ETSI EN 302 890-2 V2.1.1. Mirrors the
tests of rustflexstack::facilities::poti::{geodesy, units, state}.
"""

import math
import unittest

from flexstack.facilities.poti import units
from flexstack.facilities.poti.geodesy import distance_m, local_tangent_plane, offset_position
from flexstack.facilities.poti.state import K_1D_95, K_2D_95, ConfidenceLevel, PosConfidenceEllipse

#: Reference geodesic distances (m): GeographicLib Geodesic.WGS84.Inverse (Karney),
#: computed 2026-11-30 with geographiclib 2.x.
GEODESICS = [
    ((0.0, 0.0, 0.01, 0.0), 1105.7428),
    ((0.0, 0.0, 0.0, 0.01), 1113.1949),
    ((41.3851, 2.1734, 41.3852, 2.1735), 13.9035),
    ((41.3851, 2.1734, 41.39, 2.18), 775.1699),
    ((41.3851, 2.1734, 41.8, 2.6), 58211.4477),
    ((60.0, 10.0, 60.05, 10.1), 7881.7121),
    ((-33.9, 151.2, -33.85, 151.25), 7222.0502),
    ((70.0, 25.0, 70.2, 25.0), 22312.6572),
    ((45.0, 0.0, 45.0, 0.5), 39423.3550),
]


class TestGeodesy(unittest.TestCase):

    def test_tp_poti_rel_02_distance_accuracy(self):
        """Distances between absolute positions better than 0,55 % (6.3.3.1)."""
        for (a, b, c, d), reference in GEODESICS:
            error = abs(distance_m(a, b, c, d) - reference) / reference
            self.assertLess(error, 0.0055, f"{a},{b} -> {c},{d}")
            # In fact within 0,001 % (and 1 mm rounding of the references).
            self.assertLess(error, 1e-5 + 1e-3 / reference, f"{a},{b} -> {c},{d}")
        # Across the antimeridian.
        self.assertAlmostEqual(distance_m(0.0, 179.995, 0.0, -179.995), 2 * 556.597, delta=0.01)

    def test_tp_poti_rel_01_local_tangent_plane(self):
        """
        Local tangent plane (5.4.4, EN 302 931): East / North of a point match the
        geodesic distance and azimuth (GeographicLib) within 0,01 %.
        """
        cases = [
            ((41.3851, 2.1734), (41.3852, 2.1735), 8.3643, 11.1061),
            ((41.3851, 2.1734), (41.39, 2.18), 552.0062, 544.2219),
            ((60.0, 10.0), (60.05, 10.1), 5571.5766, 5574.8470),
            ((-33.9, 151.2), (-33.85, 151.25), 4627.3432, 5544.8809),
            ((0.0, 0.0), (0.01, 0.0), 0.0, 1105.7428),
        ]
        for o, p, e_ref, n_ref in cases:
            e, n, u = local_tangent_plane((o[0], o[1], 0.0), (p[0], p[1], 0.0))
            s = math.hypot(e_ref, n_ref)
            self.assertLess(abs(e - e_ref), 1e-4 * s + 1e-3, f"east {e} vs {e_ref}")
            self.assertLess(abs(n - n_ref), 1e-4 * s + 1e-3, f"north {n} vs {n_ref}")
            # The plane lies below the curved surface: up is about -s^2 / (2 R).
            self.assertTrue(u <= 0.0 and u > -s * s / (2 * 6.3e6) * 1.1 - 1e-6, f"up {u}")
        self.assertEqual(local_tangent_plane((10.0, 20.0, 5.0), (10.0, 20.0, 5.0)), (0.0, 0.0, 0.0))
        self.assertAlmostEqual(local_tangent_plane((10.0, 20.0, 0.0), (10.0, 20.0, 7.5))[2], 7.5, places=6)

    def test_offset_position_round_trip(self):
        lat, lon = offset_position(41.3851, 2.1734, 30.0, -40.0)
        e, n, _ = local_tangent_plane((41.3851, 2.1734, 0.0), (lat, lon, 0.0))
        self.assertAlmostEqual(e, 30.0, delta=1e-3)
        self.assertAlmostEqual(n, -40.0, delta=1e-3)
        self.assertAlmostEqual(distance_m(41.3851, 2.1734, lat, lon), 50.0, delta=1e-3)


class TestUnits(unittest.TestCase):

    def test_latitude_longitude(self):
        self.assertEqual(units.latitude(41.3851), 413_851_000)
        self.assertEqual(units.latitude(-90.0), -900_000_000)
        self.assertEqual(units.latitude(None), units.LATITUDE_UNAVAILABLE)
        self.assertEqual(units.longitude(2.17341), 21_734_100)
        self.assertEqual(units.longitude(-180.0), 1_800_000_000, "-180 is not used")
        self.assertEqual(units.longitude(181.0), -1_790_000_000)
        self.assertEqual(units.longitude(None), units.LONGITUDE_UNAVAILABLE)
        self.assertEqual(units.latitude_deg(413_851_000), 41.3851)
        self.assertIsNone(units.longitude_deg(units.LONGITUDE_UNAVAILABLE))

    def test_altitude_and_confidence(self):
        self.assertEqual(units.altitude(52.3), 5230)
        self.assertEqual(units.altitude(52.301), 5231, "<= n x 0,01 m: round up")
        self.assertEqual(units.altitude(-1000.0), -100_000)
        self.assertEqual(units.altitude(8000.0), 800_000)
        self.assertEqual(units.altitude(None), units.ALTITUDE_UNAVAILABLE)
        self.assertEqual(units.altitude_m(5230), 52.3)
        self.assertEqual(units.altitude_confidence(0.01), 0)
        self.assertEqual(units.altitude_confidence(0.011), 1)
        self.assertEqual(units.altitude_confidence(3.0), 8)  # alt-005-00
        self.assertEqual(units.altitude_confidence(200.0), 13)
        self.assertEqual(units.altitude_confidence(200.1), units.ALTITUDE_CONFIDENCE_OUT_OF_RANGE)
        self.assertEqual(units.altitude_confidence(None), units.ALTITUDE_CONFIDENCE_UNAVAILABLE)
        self.assertEqual(units.altitude_confidence_m(8), 5.0)

    def test_semi_axis_length_rules(self):
        self.assertEqual(units.semi_axis_length(3.2), 320)
        self.assertEqual(units.semi_axis_length(3.211), 322, "<= n x 0,01 m: round up")
        self.assertEqual(units.semi_axis_length(0.07), 7, "no float artefact")
        self.assertEqual(units.semi_axis_length(0.0), 1, "0 is not used")
        self.assertEqual(units.semi_axis_length(40.93), 4093)
        self.assertEqual(units.semi_axis_length(40.94), units.SEMI_AXIS_LENGTH_OUT_OF_RANGE)
        self.assertEqual(units.semi_axis_length(None), units.SEMI_AXIS_LENGTH_UNAVAILABLE)
        self.assertEqual(units.semi_axis_length_m(320), 3.2)
        self.assertIsNone(units.semi_axis_length_m(units.SEMI_AXIS_LENGTH_OUT_OF_RANGE))

    def test_angles(self):
        self.assertEqual(units.wgs84_angle(90.0), 900)
        self.assertEqual(units.wgs84_angle(-90.0), 2700)
        self.assertEqual(units.wgs84_angle(359.96), 0, "3600 is not used")
        self.assertEqual(units.wgs84_angle(0.05), 1, "half away from zero, as Rust")
        self.assertEqual(units.heading_value(None), units.ANGLE_UNAVAILABLE)
        self.assertEqual(units.angle_deg(900), 90.0)
        self.assertIsNone(units.angle_deg(units.ANGLE_UNAVAILABLE))

    def test_elevation_1609_2016(self):
        self.assertEqual(units.elevation_1609(-409.5), 0)
        self.assertEqual(units.elevation_1609(0.0), 4095)
        self.assertEqual(units.elevation_1609(52.3), 4618)
        self.assertEqual(units.elevation_1609(6143.9), 65_534)
        self.assertEqual(units.elevation_1609(9000.0), 65_534)
        self.assertEqual(units.elevation_1609(None), units.ELEVATION_NO_ALTITUDE)
        self.assertEqual(units.ELEVATION_NO_ALTITUDE, units.elevation_1609(0.0), "0 m above the ellipsoid")

    def test_speed_and_confidences(self):
        self.assertEqual(units.speed_value(13.89), 1389)
        self.assertEqual(units.speed_value(0.0), 0, "standstill")
        self.assertEqual(units.speed_value(0.001), 1)
        self.assertEqual(units.speed_value(200.0), 16_382)
        self.assertEqual(units.speed_value(None), units.SPEED_VALUE_UNAVAILABLE)
        self.assertEqual(units.speed_confidence(0.3), 30)
        self.assertEqual(units.speed_confidence(0.0), 1)
        self.assertEqual(units.speed_confidence(1.26), units.CONFIDENCE_OUT_OF_RANGE)
        self.assertEqual(units.speed_confidence(None), units.CONFIDENCE_UNAVAILABLE)
        self.assertEqual(units.heading_confidence(2.0), 20)
        self.assertEqual(units.heading_confidence(12.51), units.CONFIDENCE_OUT_OF_RANGE)
        self.assertEqual(units.confidence_value(20, 0.1), 2.0)
        self.assertIsNone(units.confidence_value(units.CONFIDENCE_UNAVAILABLE, 0.1))


class TestState(unittest.TestCase):

    def test_tp_poti_cnf_02_confidence_levels(self):
        """Inputs at other confidence levels become 95 % values (6.3.1-6.3.2)."""
        self.assertAlmostEqual(ConfidenceLevel.ONE_SIGMA.interval_95(1.0), 1.96, delta=1e-3)
        self.assertEqual(ConfidenceLevel.PERCENT_95.interval_95(2.5), 2.5)
        self.assertEqual(ConfidenceLevel.PERCENT_95_PER_AXIS.interval_95(2.5), 2.5)
        self.assertAlmostEqual(ConfidenceLevel.ONE_SIGMA.ellipse_95(1.0), 2.4477, delta=1e-4)
        self.assertAlmostEqual(ConfidenceLevel.PERCENT_95_PER_AXIS.ellipse_95(1.0), 1.2489, delta=1e-4)
        self.assertEqual(ConfidenceLevel.PERCENT_95.ellipse_95(3.0), 3.0)
        self.assertAlmostEqual(K_2D_95, math.sqrt(-2 * math.log(0.05)), places=9)
        self.assertAlmostEqual(K_1D_95, 1.959964, places=6)

    def test_ellipse_inflation_and_encoding(self):
        e = PosConfidenceEllipse(3.2, 1.0, 45.0)
        grown = e.inflated(0.5)
        self.assertEqual((grown.semi_major_m, grown.semi_minor_m), (3.7, 1.5))
        self.assertEqual(e.to_cdd(), (320, 100, 450))
        self.assertEqual(PosConfidenceEllipse.circle(2.0).to_cdd(), (200, 200, 0))


if __name__ == "__main__":
    unittest.main()
