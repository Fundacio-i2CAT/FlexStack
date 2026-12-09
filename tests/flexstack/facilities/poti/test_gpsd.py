"""
gpsd as the PoTi input of a real station, and the static source. Mirrors the tests of
rustflexstack::facilities::poti::{gpsd, source}.
"""

import socket
import threading
import unittest
from datetime import timedelta

from flexstack.facilities.poti import (ClockAccuracy, ConfidenceLevel, EllipseUncertainty,
                                       GnssClock, ItsTimestamp, Poti, StaticSource,
                                       StationGeometry, StationType, SystemClock, TpvSource,
                                       Unreliability, UnreliabilityKind)
from flexstack.facilities.poti import gpsd


def make_poti(clock) -> Poti:
    return Poti(StationGeometry(StationType.PASSENGER_CAR, 4.5, 1.8, (-1.5, 0.0, 1.4)), clock)


class TestGpsd(unittest.TestCase):

    def test_gpsd_reports_feed_poti(self):
        """
        A fake gpsd: the station sends ?WATCH, gets a fix and then a report without fix;
        PoTi turns them into a state with 95 % confidences and the GNSS fix epoch as
        timestamp, then flags it as without fix.
        """
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]
        received = []

        def serve():
            conn, _ = server.accept()
            with conn:
                received.append(conn.makefile("r").readline())
                conn.sendall(
                    b'{"class":"VERSION","release":"3.25"}\n'
                    b'{"class":"TPV","mode":3,"time":"2026-12-01T10:00:00.200Z","lat":41.3851,'
                    b'"lon":2.1734,"altHAE":52.3,"epx":2.0,"epy":3.0,"epv":5.0,"track":90.0,'
                    b'"speed":13.89,"eps":0.3,"epd":1.5}\n'
                    b'{"class":"TPV","mode":1}\n')

        thread = threading.Thread(target=serve)
        thread.start()
        poti = make_poti(SystemClock(ClockAccuracy.known(timedelta(0))))
        states = []
        poti.add_callback(states.append)
        with gpsd.watch(f"127.0.0.1:{port}") as stream:
            self.assertEqual(gpsd.feed(stream, poti, TpvSource()), 1)
        thread.join()
        server.close()
        self.assertEqual(received[0].encode(), gpsd.watch_command(False))
        s = states[0]
        self.assertEqual(s.timestamp, ItsTimestamp.parse_iso8601_utc("2026-12-01T10:00:00.200Z"))
        self.assertAlmostEqual(s.altitude_m, 52.3 - 1.4)
        self.assertIsNotNone(s.confidence.horizontal)
        self.assertIsNotNone(s.confidence.speed_mps)
        self.assertEqual(poti.latest().unreliable, Unreliability(UnreliabilityKind.NO_FIX))

    def test_pps_reports_synchronise_the_gnss_clock(self):
        """With a GNSS clock, PPS reports synchronise it (1 us) while TPV fixes feed PoTi."""
        local = [1_764_583_200_300_000]
        clock = GnssClock(local=lambda: local[0])
        poti = make_poti(clock)
        lines = [
            '{"class":"PPS","real_sec":1764583200,"real_nsec":0,"clock_sec":1764583200,'
            '"clock_nsec":300000000,"precision":-20}',
            '{"class":"TPV","mode":3,"time":"2025-12-01T10:00:00.000Z","lat":41.0,"lon":2.0,'
            '"epx":1.0,"epy":1.0}',
            'not json',
        ]
        self.assertEqual(gpsd.feed(lines, poti, TpvSource(), clock), 1)
        self.assertEqual(clock.now(), ItsTimestamp.from_unix_utc_micros(1_764_583_200_000_000),
                         "local 300 ms fast, corrected")
        self.assertLess(clock.accuracy().error, timedelta(microseconds=10))
        self.assertTrue(poti.latest().is_reliable())


class TestStaticSource(unittest.TestCase):

    def test_static_source(self):
        """A static station (R-ITS-S, 6.2.9): its surveyed position, standing still, no
        heading, 95 % uncertainty."""
        m = StaticSource(41.3851, 2.1734, 52.3, 0.05, 0.1).measure()
        self.assertEqual((m.latitude_deg, m.longitude_deg, m.altitude_hae_m), (41.3851, 2.1734, 52.3))
        self.assertEqual((m.speed_mps, m.heading_deg, m.vertical_speed_mps), (0.0, None, 0.0))
        self.assertEqual(m.horizontal_uncertainty, EllipseUncertainty(0.05, 0.05, 0.0))
        self.assertEqual((m.vertical_uncertainty_m, m.level), (0.1, ConfidenceLevel.PERCENT_95))
        self.assertIsNone(StaticSource(41.0, 2.0).measure().horizontal_uncertainty)


if __name__ == "__main__":
    unittest.main()
