"""
ITS-S reference positions of all station types, ETSI EN 302 890-2 V2.1.1 clause 6.2.
Mirrors the tests of rustflexstack::facilities::poti::geometry.
"""

import unittest

from flexstack.facilities.poti import (DrivingEnd, GeometryError, ReferenceRule, StationGeometry,
                                       StationType, TrailerData)
from flexstack.facilities.poti import geometry as g_mod
from flexstack.facilities.poti.geodesy import local_tangent_plane


def shift(g, heading):
    """East / North (m) of the reference position from the antenna, and its altitude."""
    lat, lon, alt = g.antenna_to_reference(41.0, 2.0, 10.0, heading)
    e, n, _ = local_tangent_plane((41.0, 2.0, 0.0), (lat, lon, 0.0))
    return e, n, alt


def car(antenna=(-1.5, 0.0, 1.4)):
    return StationGeometry(StationType.PASSENGER_CAR, 4.5, 1.8, antenna)


class TestGeometry(unittest.TestCase):

    def assertShift(self, actual, expected):
        self.assertAlmostEqual(actual[0], expected[0], delta=1e-3)
        self.assertAlmostEqual(actual[1], expected[1], delta=1e-3)

    def assertGeometryError(self, g, kind, ref_point_id=None):
        with self.assertRaises(GeometryError) as caught:
            g.validate()
        self.assertEqual(caught.exception, GeometryError(kind, ref_point_id))

    def test_tp_poti_ref_01_every_station_type_has_a_reference(self):
        """A reference position is defined for every station type (6.2.1)."""
        for code in range(16):
            t = StationType.from_code(code)
            self.assertEqual(t.code(), code)
            self.assertIsInstance(t.reference_rule(), ReferenceRule)
        self.assertIsNone(StationType.from_code(16))

    def test_tp_poti_ref_02_passenger_car_front_centre(self):
        """Passenger car: ground, front centre; antenna 1,5 m behind it, 1,4 m up (6.2.2)."""
        g = car()
        self.assertIs(g.station_type.reference_rule(), ReferenceRule.FRONT_CENTRE)
        e, n, alt = shift(g, 0.0)
        self.assertShift((e, n), (0.0, 1.5))
        self.assertAlmostEqual(alt, 10.0 - 1.4)
        self.assertShift(shift(g, 90.0), (1.5, 0.0))
        g = car((-1.5, 0.3, 1.4))
        self.assertShift(shift(g, 0.0), (0.3, 1.5))
        self.assertEqual(g.ref_points()[0].id, 0)
        g.validate()

    def test_tp_poti_ref_03_trailer(self):
        """Trailer behind a car: its RefPoint after the car's, shifted by HitchOffset (6.2.2)."""
        g = car().evolve(trailers=[TrailerData.basic(1, 3.0).evolve(hitch_offset_m=0.4)])
        g.validate()
        points = g.ref_points()
        self.assertEqual([p.id for p in points], [0, 1])
        self.assertAlmostEqual(points[1].offset_from_previous_m, 4.9)
        self.assertIs(StationType.TRAILER.reference_rule(), ReferenceRule.FRONT_CENTRE)

    def test_tp_poti_ref_04_trucks(self):
        """Trucks: front centre; RefPoint 1 at the rear (rigid) or the turning point (tractor) (6.2.3)."""
        rigid = StationGeometry(StationType.HEAVY_TRUCK, 12.0, 2.55, (-2.0, 0.0, 3.5))
        self.assertEqual(rigid.reference_in_box(), (0.0, 0.0))
        tractor = rigid.evolve(length_m=6.0, hitch_point_offset_m=4.2,
                               trailers=[TrailerData.overhanging(1, 1.6, 12.0)])
        tractor.validate()
        self.assertAlmostEqual(tractor.ref_points()[1].offset_from_previous_m, 4.2)
        self.assertGeometryError(tractor.evolve(hitch_point_offset_m=None),
                                 g_mod.MISSING_HITCH_POINT_OFFSET)

    def test_tp_poti_ref_05_overhanging_trailers(self):
        """
        Overhanging trailers: overhangs sum to the length; a second overhanging trailer
        needs ExtRearOverhang (6.2.3).
        """
        base = StationGeometry(StationType.HEAVY_TRUCK, 6.0, 2.55, (-2.0, 0.0, 3.5),
                               hitch_point_offset_m=4.2)
        first = TrailerData.overhanging(1, 1.5, 8.0).evolve(length_m=10.0)
        self.assertGeometryError(base.evolve(trailers=[first]), g_mod.OVERHANG_SUM, 1)
        base.evolve(trailers=[first.evolve(ext_rear_overhang_m=0.5)]).validate()
        first = first.evolve(length_m=9.5)
        second = TrailerData.overhanging(2, 1.0, 7.0)
        self.assertGeometryError(base.evolve(trailers=[first, second]),
                                 g_mod.MISSING_EXT_REAR_OVERHANG, 1)
        base.evolve(trailers=[first.evolve(ext_rear_overhang_m=1.0, length_m=10.5), second]).validate()
        missing = TrailerData.overhanging(1, 1.0, 7.0).evolve(front_overhang_m=None)
        self.assertGeometryError(base.evolve(trailers=[missing]), g_mod.MISSING_OVERHANG, 1)

    def test_tp_poti_ref_06_ref_point_angles(self):
        """RefPointAngles are kept per RefPoint, relative to the previous one (6.2.3)."""
        t1 = TrailerData.overhanging(1, 1.5, 8.0).evolve(
            angle_deg=-12.0, ext_rear_overhang_m=0.5, length_m=10.0)
        t2 = TrailerData.overhanging(2, 1.0, 7.0).evolve(angle_deg=5.0)
        g = StationGeometry(StationType.HEAVY_TRUCK, 6.0, 2.55, (-2.0, 0.0, 3.5),
                            hitch_point_offset_m=4.2, trailers=[t1, t2])
        g.validate()
        self.assertEqual([p.angle_deg for p in g.ref_points()], [None, -12.0, 5.0])
        self.assertGeometryError(g.evolve(trailers=[t1, t2.evolve(ref_point_id=3)]),
                                 g_mod.REF_POINT_IDS)

    def test_tp_poti_ref_07_bus(self):
        """Buses: front centre; an articulated bus provides trailer length and angle (6.2.4)."""
        bus = StationGeometry(StationType.BUS, 18.0, 2.55, (-3.0, 0.0, 3.0), hitch_point_offset_m=11.0)
        self.assertEqual(bus.reference_in_box(), (0.0, 0.0))
        self.assertGeometryError(bus.evolve(trailers=[TrailerData.basic(1, 7.0)]),
                                 g_mod.MISSING_TRAILER_ANGLE, 1)
        bus.evolve(trailers=[TrailerData.basic(1, 7.0).evolve(angle_deg=3.0)]).validate()

    def test_tp_poti_ref_08_two_wheelers(self):
        """Two-wheelers: ground centre of the bounding box; with a trailer, length and angle (6.2.5)."""
        for t in (StationType.CYCLIST, StationType.MOPED, StationType.MOTORCYCLE):
            g = StationGeometry(t, 2.0, 0.8, (-1.0, 0.0, 1.0))
            self.assertEqual(g.reference_in_box(), (-1.0, 0.0))
            e, n, alt = shift(g, 30.0)
            self.assertShift((e, n), (0.0, 0.0))
            self.assertAlmostEqual(alt, 9.0)
            self.assertGeometryError(g.evolve(trailers=[TrailerData.basic(1, 1.2)]),
                                     g_mod.MISSING_TRAILER_ANGLE, 1)

    def test_tp_poti_ref_09_pedestrian(self):
        """Pedestrians: ground centre of the face side (6.2.6)."""
        g = StationGeometry(StationType.PEDESTRIAN, 0.4, 0.6, (-0.1, 0.0, 1.0))
        self.assertIs(g.station_type.reference_rule(), ReferenceRule.FACE_SIDE)
        self.assertShift(shift(g, 0.0), (0.0, 0.1))

    def test_tp_poti_ref_11_tram_follows_the_driver(self):
        """Trams: front centre of the active driving end; length of the combination (6.2.8)."""
        g = StationGeometry(StationType.TRAM, 30.0, 2.65, (-10.0, 0.0, 3.5))
        self.assertShift(shift(g, 0.0), (0.0, 10.0))
        g = g.evolve(driving_end=DrivingEnd.B)
        self.assertEqual(g.reference_in_box(), (-30.0, 0.0))
        self.assertShift(shift(g, 180.0), (0.0, -20.0))

    def test_tp_poti_ref_12_roadside_unit(self):
        """R-ITS-S: the ground position of its antenna (6.2.9)."""
        g = StationGeometry(StationType.INFRASTRUCTURE, 1.0, 1.0, (0.0, 0.0, 6.0))
        e, n, alt = shift(g, 123.0)
        self.assertShift((e, n), (0.0, 0.0))
        self.assertAlmostEqual(alt, 4.0)
        self.assertEqual(g.lever_arm_m(), 0.0)

    def test_dimensions_are_checked(self):
        self.assertGeometryError(StationGeometry(StationType.PASSENGER_CAR, 0.0, 1.8),
                                 g_mod.DIMENSIONS)


if __name__ == "__main__":
    unittest.main()
