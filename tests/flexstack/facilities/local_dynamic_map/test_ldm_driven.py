"""
An LDM driven by its owner ("Reactive" maintenance and service, ``LDMFacility.maintain``)
on the stack's time source: records expire and subscriptions fire only when the owner
calls ``maintain``, by the time source's clock, never by the host clock (discrete-event
simulation). Mirrors ``tests/driven_ldm.rs`` of RustFlexstack.
"""
import unittest

from flexstack.facilities.local_dynamic_map.dictionary_database import DictionaryDataBase
from flexstack.facilities.local_dynamic_map.factory import LDMFactory
from flexstack.facilities.local_dynamic_map.ldm_classes import (
    AccessPermission,
    AddDataProviderReq,
    Circle,
    GeometricArea,
    Location,
    RegisterDataConsumerReq,
    RegisterDataProviderReq,
    SubscribeDataobjectsReq,
    TimestampIts,
    TimeValidity,
)
from flexstack.facilities.local_dynamic_map.ldm_constants import CAM
from flexstack.facilities.local_dynamic_map.ldm_maintenance_reactive import LDMMaintenanceReactive
from flexstack.facilities.local_dynamic_map.ldm_service_reactive import LDMServiceReactive
from flexstack.facilities.poti import ItsTimestamp, KinematicState, StationType
from flexstack.utils.time_service import TimeService

#: 2026-01-01T00:00:00Z, seconds since the Unix epoch.
START_S = 1_767_225_600


class TestDrivenLdm(unittest.TestCase):
    """Driven LDM on the time source."""

    def setUp(self):
        self.now_ms = 0
        TimeService.set_source(lambda: START_S + self.now_ms / 1000)

    def tearDown(self):
        TimeService.reset_source()

    def test_driven_ldm_runs_on_the_time_source(self):
        station = Location.initializer(latitude=415_520_000, longitude=21_340_000)
        ldm = LDMFactory().create_ldm(
            station,
            ldm_maintenance_type="Reactive",
            ldm_service_type="Reactive",
            ldm_database_type="Dictionary",
        )
        ldm.if_ldm_3.register_data_provider(
            RegisterDataProviderReq(CAM, (AccessPermission.CAM,), TimeValidity(2))
        )
        ldm.if_ldm_4.register_data_consumer(
            RegisterDataConsumerReq(
                CAM,
                (AccessPermission.CAM,),
                GeometricArea(circle=Circle(radius=5000), rectangle=None, ellipse=None),
            )
        )
        notifications = []
        ldm.if_ldm_4.subscribe_data_consumer(
            SubscribeDataobjectsReq(
                application_id=CAM, data_object_type=(CAM,), notify_time=TimestampIts(500)
            ),
            lambda response: notifications.append((self.now_ms, len(response.data_objects))),
        )
        # A CAM of a vehicle ~110 m away, valid for 2 s from now.
        added = ldm.if_ldm_3.add_provider_data(
            AddDataProviderReq(
                application_id=CAM,
                timestamp=TimestampIts.initialize_with_utc_timestamp_seconds(),
                location=Location.initializer(latitude=415_530_000, longitude=21_340_000),
                data_object={"header": {"stationId": 1}, "cam": {"generationDeltaTime": 904}},
                time_validity=TimeValidity(2),
            )
        )
        self.assertEqual(added.data_object_id, 0)

        def stored() -> int:
            return len(ldm.ldm_maintenance.get_all_data_containers())

        ldm.maintain()
        self.assertEqual(notifications, [], "interval not elapsed at t = 0")
        self.now_ms = 499
        ldm.maintain()
        self.assertEqual(notifications, [], "499 ms < 500 ms")
        self.now_ms = 500
        self.assertEqual(notifications, [], "only maintain notifies")
        ldm.maintain()
        self.assertEqual(notifications, [(500, 1)])

        self.now_ms = 2_000
        ldm.maintain()
        self.assertEqual(stored(), 1, "valid up to timestamp + 2 s")
        self.assertEqual(notifications[-1], (2_000, 1))
        self.now_ms = 2_001
        ldm.maintain()
        self.assertEqual(stored(), 0, "expired on the time source")
        # Unlike RustFlexstack, an empty result is not notified.
        self.now_ms = 2_500
        ldm.maintain()
        self.assertEqual(len(notifications), 2)

    def test_reactive_maintenance_runs_on_the_time_source(self):
        """The reactive trash collection interval (1 s) is measured on the time source."""
        maintenance = LDMMaintenanceReactive(Location.initializer(), DictionaryDataBase())
        service = LDMServiceReactive(maintenance)
        self.assertEqual(maintenance.last_trash_collection_time, START_S)
        self.assertEqual(service.last_subscription_time, START_S)

    def test_its_timestamp_keeps_milliseconds(self):
        self.now_ms = 2_001
        self.assertEqual(
            TimestampIts.initialize_with_utc_timestamp_seconds().timestamp_its,
            694_310_405_000 + 2_001,
        )

    def test_area_follows_the_station(self):
        """
        The area of maintenance follows the station's PoTi state; records outside it are
        removed by the next maintenance (mirrors driven_ldm.rs area_follows_the_station).
        """
        station = Location.initializer(latitude=415_520_000, longitude=21_340_000, radius=1000)
        ldm = LDMFactory().create_ldm(station, ldm_maintenance_type="Reactive",
                                      ldm_service_type="Reactive", ldm_database_type="Dictionary")
        ldm.if_ldm_3.register_data_provider(
            RegisterDataProviderReq(CAM, (AccessPermission.CAM,), TimeValidity(3_600)))
        ldm.if_ldm_3.add_provider_data(AddDataProviderReq(
            application_id=CAM, timestamp=TimestampIts.initialize_with_utc_timestamp_seconds(),
            location=Location.initializer(latitude=415_520_000, longitude=21_340_000),
            data_object={"header": {"stationId": 1}, "cam": {}}, time_validity=TimeValidity(3_600)))

        def stored() -> int:
            return len(ldm.ldm_maintenance.get_all_data_containers())

        ldm.maintain()
        self.assertEqual(stored(), 1, "at the centre")
        t = ItsTimestamp.from_tai_micros(720_000_000_000_000)
        ldm.update_area_from_poti(KinematicState(t, t, StationType.PASSENGER_CAR, 41.552 + 0.018, 2.134))
        ldm.maintain()
        self.assertEqual(stored(), 0, "outside the area after the station moved")


if __name__ == "__main__":
    unittest.main()
