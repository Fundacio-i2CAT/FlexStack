"""
DENM detection zone from the station's trajectory (ETSI TS 103 831 6.1.3.3, Annex A;
ETSI EN 302 890-2 5.4.4) and the CDD Path builder. Mirrors the trace tests of
rustflexstack::facilities::decentralized_environmental_notification_service and
rustflexstack::facilities::poti::path.
"""

import unittest
from unittest.mock import MagicMock

from flexstack.applications.road_hazard_signalling_service.service_access_point import DENRequest
from flexstack.facilities.ca_basic_service.cam_transmission_management import VehicleData
from flexstack.facilities.decentralized_environmental_notification_service.den_service import (
    DecentralizedEnvironmentalNotificationService,
)
from flexstack.facilities.decentralized_environmental_notification_service.denm_transmission_management import (  # noqa: E501
    _detection_zone,
)
from flexstack.facilities.poti import (ItsTimestamp, KinematicState, PathHistory, StationType,
                                       Waypoint, chained_path, units)
from flexstack.facilities.poti.geodesy import offset_position

T0 = 720_000_000_000_000


def at(north_m: float, east_m: float, ms: int) -> Waypoint:
    lat, lon = offset_position(41.3851, 2.1734, east_m, north_m)
    return Waypoint(ItsTimestamp(T0 + ms * 1_000), lat, lon, 10.0)


class TestPath(unittest.TestCase):

    def test_tp_poti_rel_03_chained_path(self):
        """
        The first PathPoint is relative to the reference position, each next one to the
        previous point, with the travel time between them (CDD Path; TS 103 831 Annex A).
        """
        reference = at(30.0, 0.0, 3_000)
        history = [at(20.0, 0.0, 2_000), at(10.0, 0.0, 1_000), at(0.0, 0.0, 0)]
        path = chained_path(reference, history, 40, True)
        self.assertEqual(len(path), 3)
        for step in path:
            (dlat, dlon, dalt), dt = step.to_cdd()
            self.assertTrue(-901 <= dlat <= -897, dlat)
            self.assertEqual((dlon, dalt, dt), (0, 0, 100))
        self.assertTrue(all(s.delta_time_s is None for s in chained_path(reference, history, 40, False)))
        self.assertEqual(len(chained_path(reference, history, 2, True)), 2)
        far = [at(20.0, 0.0, 2_000), at(-2_000.0, 0.0, 1_000), at(-2_010.0, 0.0, 0)]
        self.assertEqual(len(chained_path(reference, far, 40, True)), 1)
        self.assertEqual(units.path_delta_time(0.0), 1)
        self.assertEqual(units.path_delta_time(0.011), 2)
        self.assertEqual(units.path_delta_time(655.35), 65_535)
        self.assertIsNone(units.path_delta_time(655.36))

    def test_path_history_records_the_trajectory(self):
        """Points at least the minimum spacing apart, the newest max_points, cut at an instant."""
        h = PathHistory(5.0, 3)
        for i, north in enumerate([0.0, 2.0, 6.0, 12.0, 18.0]):
            h.record(at(north, 0.0, i * 100))
        points = h.newest_first()
        self.assertEqual(len(points), 3)
        self.assertEqual(points[0], at(18.0, 0.0, 400))
        self.assertEqual(points[2], at(6.0, 0.0, 200))
        self.assertEqual(h.newest_first(ItsTimestamp(T0 + 300_000))[0], at(12.0, 0.0, 300))


class TestDenTraces(unittest.TestCase):

    def test_detection_zone_from_the_trajectory(self):
        """
        detectionZonesToEventPosition: the point closest in time first, relative to the
        event position and detection time, each next one to the previous point, all with
        pathDeltaTime; without a trajectory, one point at the event.
        """
        t0 = ItsTimestamp.parse_iso8601_utc("2026-12-01T10:00:10Z")

        def south(m: float, s_before: int) -> Waypoint:
            lat, lon = offset_position(41.3851, 2.1734, 0.0, -m)
            return Waypoint(ItsTimestamp(t0.tai_micros() - s_before * 1_000_000), lat, lon, 10.0)

        request = DENRequest(
            detection_time=t0.timestamp_its_millis(),
            event_position={"latitude": 413_851_000, "longitude": 21_734_000},
            trace=[south(10.0, 1), south(20.0, 2), south(30.0, 3)])
        path = _detection_zone(request)
        self.assertEqual(len(path), 3)
        for p in path:
            self.assertTrue(-901 <= p["pathPosition"]["deltaLatitude"] <= -897)
            self.assertEqual(p["pathPosition"]["deltaLongitude"], 0)
            self.assertEqual(p["pathDeltaTime"], 100)
        empty = _detection_zone(DENRequest(event_position={"latitude": 413_851_000,
                                                           "longitude": 21_734_000}))
        self.assertEqual(empty, [{"pathPosition": {"deltaLatitude": 0, "deltaLongitude": 0,
                                                   "deltaAltitude": 12_800}}])

    def test_trajectory_from_poti_states_feeds_the_traces(self):
        """
        The service records the station's trajectory from its PoTi states and uses it, up
        to the detection time, as the trace of the DENMs it triggers.
        """
        service = DecentralizedEnvironmentalNotificationService(
            MagicMock(), VehicleData(station_id=7, station_type=5), start_scheduler=False)
        self.addCleanup(service.stop)
        t0 = ItsTimestamp.parse_iso8601_utc("2026-12-01T10:00:00Z")
        for i in range(5):
            t = t0.add_micros(i * 1_000_000)
            service.set_ego_position_from_poti(
                KinematicState(t, t, StationType.PASSENGER_CAR, 41.3851 + i * 9e-5, 2.1734))
        self.assertEqual(len(service.recent_trajectory()), 5)
        detection = t0.add_micros(2_500_000)
        tm = service.denm_transmission_management
        request = tm._with_trace(DENRequest(detection_time=detection.timestamp_its_millis()))
        self.assertEqual([w.time for w in request.trace],
                         [t0.add_micros(2_000_000), t0.add_micros(1_000_000), t0])
        own = DENRequest(trace=request.trace[:1])
        self.assertEqual(len(tm._with_trace(own).trace), 1)


if __name__ == "__main__":
    unittest.main()
