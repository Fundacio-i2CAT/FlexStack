"""
PoTi service access points, ETSI EN 302 890-2 V2.1.1 clause 5.5: the GeoNetworking
long position vector from the NF-SAP data and its PAI. Mirrors the tests in rustflexstack
geonet position_vector.rs / router.rs.
"""

import dataclasses
import unittest

from flexstack.facilities.poti import (ItsTimestamp, KinematicState, NetworkPosition,
                                       PosConfidenceEllipse, StationType)
from flexstack.geonet.gn_address import GNAddress, M, MID, ST
from flexstack.geonet.mib import MIB
from flexstack.geonet.position_vector import TST, LongPositionVector
from flexstack.geonet.router import Router


def network_position(semi_major_m, reliable):
    horizontal = None if semi_major_m is None else PosConfidenceEllipse(semi_major_m, 1.0, 0.0)
    return NetworkPosition(ItsTimestamp.parse_iso8601_utc("2026-11-30T10:00:00.250Z"), 41.3851,
                           2.1734, horizontal, 13.89, 90.25, reliable)


class TestNetworkSap(unittest.TestCase):

    def test_tp_poti_sap_05_lpv_from_poti(self):
        """
        GeoNetworking gets time, position and the horizontal confidence from PoTi
        (NF-SAP, Table 2): the long position vector carries them.
        """
        addr = GNAddress(m=M.GN_UNICAST, st=ST.PASSENGER_CAR, mid=MID(b"\x01\x02\x03\x04\x05\x06"))
        p = network_position(3.0, True)
        lpv = LongPositionVector.from_poti(p, addr, 80.0)
        self.assertEqual(lpv.gn_addr, addr)
        self.assertEqual(lpv.tst, TST.from_its_timestamp(p.timestamp))
        self.assertEqual(lpv.tst.msec, p.timestamp.tst_millis())
        # Same TST as the UTC conversion in use (after 2017).
        self.assertEqual(lpv.tst, TST.set_in_normal_timestamp_milliseconds(
            p.timestamp.to_unix_utc_micros() // 1000))
        self.assertEqual((lpv.latitude, lpv.longitude), (413_851_000, 21_734_000))
        self.assertEqual((lpv.s, lpv.h), (1389, 902))
        self.assertTrue(lpv.pai)
        self.assertEqual(LongPositionVector.decode(lpv.encode()), lpv)

    def test_tp_poti_sap_06_pai_rule(self):
        """
        PAI = semi-major confidence < itsGnPaiInterval / 2 (ETSI TS 103 836-4-1); unset
        without confidence or when PoTi reports the state as unreliable.
        """
        self.assertTrue(network_position(39.99, True).pai(80.0))
        self.assertFalse(network_position(40.0, True).pai(80.0))
        self.assertFalse(network_position(5.0, True).pai(8.0), "MIB interval used")
        self.assertFalse(network_position(None, True).pai(80.0))
        self.assertFalse(network_position(3.0, False).pai(80.0))
        p = network_position(3.0, True)
        p = dataclasses.replace(p, horizontal=PosConfidenceEllipse(3.0, 45.0, 0.0))
        self.assertFalse(p.pai(80.0), "the larger axis counts")

    def test_refresh_from_poti_uses_mib(self):
        """The router builds its ego LPV from a PoTi state with its own MIB."""
        router = Router(MIB())
        p = NetworkPosition(ItsTimestamp(720_000_000_123_000), 41.3851, 2.1734,
                            PosConfidenceEllipse.circle(10.0), 5.0, 45.0, True)
        router.refresh_from_poti(p)
        ego = router.ego_position_vector
        self.assertEqual(ego.latitude, 413_851_000)
        self.assertEqual(ego.tst.msec, 720_000_000_123 % 2**32)
        self.assertTrue(ego.pai, "10 m < 80 / 2")
        router.mib = dataclasses.replace(router.mib, itsGnPaiInterval=16)
        router.refresh_from_poti(p)
        self.assertFalse(router.ego_position_vector.pai, "10 m >= 16 / 2")
        router.mib = dataclasses.replace(router.mib, itsGnPaiInterval=80)
        router.refresh_from_poti(dataclasses.replace(p, reliable=False))
        self.assertFalse(router.ego_position_vector.pai)

    def test_tp_poti_rel_02_gn_distance_wgs84(self):
        """
        GN distances on the WGS84 ellipsoid (ETSI EN 302 890-2 6.3.3.1): 0,01 degree of
        latitude at the equator is 1105,7428 m (GeographicLib); the former sphere of
        6 371 km gave 1111,95 m (+0,56 %).
        """
        # pylint: disable=protected-access
        d = Router._distance_m(0, 0, 100_000, 0)
        self.assertLess(abs(d - 1105.7428) / 1105.7428, 1e-4)

    def test_tp_poti_sap_07_generation_location_from_poti(self):
        """
        A PoTi state refreshes both the LPV (NF-SAP) and the security header's
        generationLocation, elevation per IEEE 1609.2-2016 (SF-SAP, Table 3).
        """
        # pylint: disable=protected-access
        router = Router(MIB())
        self.assertEqual(router._generation_location()["elevation"], 4095, "no altitude yet: 0 m (HAE)")
        t = ItsTimestamp(720_000_000_000_000)
        router.update_from_poti_state(KinematicState(
            timestamp=t, measured_at=t, station_type=StationType.PASSENGER_CAR,
            latitude_deg=41.3851, longitude_deg=2.1734, altitude_m=52.3,
            horizontal_speed_mps=10.0, heading_deg=0.0))
        self.assertEqual(router._generation_location(),
                         {"latitude": 413_851_000, "longitude": 21_734_000, "elevation": 4618})
        self.assertEqual(router.ego_position_vector.latitude, 413_851_000)
        # A 2D fix (no altitude) keeps the last known elevation.
        router.update_from_poti_state(KinematicState(
            timestamp=t, measured_at=t, station_type=StationType.PASSENGER_CAR,
            latitude_deg=41.3851, longitude_deg=2.1734, horizontal_speed_mps=10.0, heading_deg=0.0))
        self.assertEqual(router._generation_location()["elevation"], 4618)

    def test_tpv_pai_threshold(self):
        """
        Legacy TPV path: PAI of EN 302 636-4-1, semi-major (per-axis 95 % x 1,249) <
        itsGnPaiInterval / 2 (mirrors gpsd_location_service.rs parse_tpv_pai_threshold).
        """
        def pai(epx):
            router = Router(MIB())
            router.refresh_ego_position_vector({
                "class": "TPV", "mode": 3, "time": "2026-11-30T10:00:00.000Z", "lat": 41.0,
                "lon": 2.0, "speed": 0.0, "track": 0.0, "epx": epx, "epy": 1.0})
            return router.ego_position_vector.pai
        self.assertTrue(pai(20.0), "20 m x 1,249 = 25 m < 40 m")
        self.assertTrue(pai(32.0), "32 m x 1,249 = 39,97 m < 40 m")
        self.assertFalse(pai(32.1), "32,1 m x 1,249 = 40,09 m")
        self.assertFalse(pai(35.0))


if __name__ == "__main__":
    unittest.main()
