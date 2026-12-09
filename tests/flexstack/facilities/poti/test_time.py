"""
PoTi time information management, ETSI EN 302 890-2 V2.1.1. Mirrors the tests of
rustflexstack::facilities::poti::time and tests/time_source.rs.
"""

import unittest
from datetime import timedelta

from flexstack.facilities.ca_basic_service.cam_transmission_management import GenerationDeltaTime
from flexstack.facilities.poti import (
    BeforeItsEpoch,
    ClockAccuracy,
    InvalidUtc,
    ItsTimestamp,
    LEAP_SECONDS,
    MaxTimeDiff,
    MaxTimeDiffTooLarge,
    P_POTI_MAX_TIME_DIFF,
    SystemClock,
    UtcParts,
    leap_seconds_at_unix_us,
)
from flexstack.facilities.poti.time import ITS_EPOCH_UNIX_S, _civil_from_days
from flexstack.geonet.position_vector import TST
from flexstack.utils.time_service import ELAPSED_SECONDS, TimeService

US = 1_000_000


def its(y, mo, d, h, mi, s, us):
    return ItsTimestamp.from_utc_parts(UtcParts(y, mo, d, h, mi, s, us))


class TestPotiTime(unittest.TestCase):

    def test_tp_poti_tim_01_its_time_epoch_and_tai(self):
        """ITS time is TAI-based, epoch 2004-01-01T00:00:00Z (5.4.5)."""
        self.assertEqual(its(2004, 1, 1, 0, 0, 0, 0), ItsTimestamp())
        # TS 102 894-2 example: 2007-01-01T00:00:00Z, one leap second after the epoch.
        self.assertEqual(its(2007, 1, 1, 0, 0, 0, 0).timestamp_its_millis(), 94_694_401_000)
        # Since 2017: UTC - epoch + 5 s (the ELAPSED_SECONDS of TimeService).
        unix_s = 1_767_225_600  # 2026-01-01
        t = ItsTimestamp.from_unix_utc_micros(unix_s * US)
        self.assertEqual(t.tai_micros(), (unix_s - ITS_EPOCH_UNIX_S + ELAPSED_SECONDS) * US)
        self.assertEqual(leap_seconds_at_unix_us(unix_s * US), ELAPSED_SECONDS)
        with self.assertRaises(BeforeItsEpoch):
            ItsTimestamp.from_unix_utc_micros(ITS_EPOCH_UNIX_S * US - 1)

    def test_tp_poti_tim_02_leap_seconds(self):
        """Leap seconds are counted, including the inserted second itself (5.4.6)."""
        for k, leap_unix_s in enumerate(LEAP_SECONDS):
            y, mo, d = _civil_from_days(leap_unix_s // 86_400 - 1)
            before = its(y, mo, d, 23, 59, 59, 500_000)
            leap = its(y, mo, d, 23, 59, 60, 500_000)
            after = ItsTimestamp.from_unix_utc_micros(leap_unix_s * US + 500_000)
            self.assertEqual(leap.micros_since(before), US, f"leap second {k}")
            self.assertEqual(after.micros_since(leap), US, f"leap second {k}")
            # Unix time skips the leap second: 1 s of Unix time, 2 s of ITS time.
            unix_before = ItsTimestamp.from_unix_utc_micros(leap_unix_s * US - 500_000)
            self.assertEqual(after.micros_since(unix_before), 2 * US)
            self.assertEqual(leap_seconds_at_unix_us(leap_unix_s * US), k + 1)
        # gpsd reports the leap second as second 60.
        self.assertEqual(ItsTimestamp.parse_iso8601_utc("2016-12-31T23:59:60.500Z"),
                         its(2016, 12, 31, 23, 59, 60, 500_000))
        # Second 60 exists only at the end of a day followed by a leap second.
        with self.assertRaises(InvalidUtc):
            ItsTimestamp.parse_iso8601_utc("2016-12-30T23:59:60Z")
        with self.assertRaises(InvalidUtc):
            ItsTimestamp.from_utc_parts(UtcParts(2016, 12, 31, 23, 58, 60, 0))
        # Before the first leap second, ITS time is UTC - epoch.
        self.assertEqual(its(2005, 6, 1, 0, 0, 0, 0).tai_micros(), 517 * 86_400 * US)

    def test_tp_poti_tim_03_its_time_utc_conversion(self):
        """ITS time <-> UTC in both directions (5.4.7)."""
        for p in [
            UtcParts(2004, 1, 1, 0, 0, 0, 0),
            UtcParts(2005, 12, 31, 23, 59, 59, 999_999),
            UtcParts(2005, 12, 31, 23, 59, 60, 0),
            UtcParts(2005, 12, 31, 23, 59, 60, 999_999),
            UtcParts(2006, 1, 1, 0, 0, 0, 0),
            UtcParts(2012, 6, 30, 23, 59, 60, 250_000),
            UtcParts(2016, 12, 31, 23, 59, 60, 1),
            UtcParts(2024, 2, 29, 12, 30, 45, 123_456),
            UtcParts(2026, 11, 30, 23, 59, 59, 999_999),
        ]:
            self.assertEqual(ItsTimestamp.from_utc_parts(p).to_utc_parts(), p, f"round trip of {p}")
        for unix_us in [ITS_EPOCH_UNIX_S * US, 1_136_073_599 * US + 999_999,
                        1_136_073_600 * US, 1_767_225_600_250_123]:
            self.assertEqual(ItsTimestamp.from_unix_utc_micros(unix_us).to_unix_utc_micros(), unix_us)
        # Unix time cannot represent the leap second: mapped to the second after it.
        self.assertEqual(its(2016, 12, 31, 23, 59, 60, 400_000).to_unix_utc_micros(),
                         1_483_228_800 * US)
        self.assertEqual(ItsTimestamp.parse_iso8601_utc("2026-11-30T10:00:00.25Z"),
                         its(2026, 11, 30, 10, 0, 0, 250_000))
        for bad in ["2026-11-30T10:00:00", "2026-13-01T00:00:00Z", "2026-02-29T00:00:00Z", "x"]:
            with self.assertRaises(InvalidUtc, msg=bad):
                ItsTimestamp.parse_iso8601_utc(bad)

    def test_tp_poti_tim_05_station_clock_follows_time_source(self):
        """The station clock is the stack's time source (6.3.4)."""
        unix_us = 1_767_225_600_250_123
        TimeService.set_source(lambda: unix_us / US)
        try:
            self.assertEqual(SystemClock().now(), ItsTimestamp.from_unix_utc_micros(unix_us))
        finally:
            TimeService.reset_source()

    def test_tp_poti_tim_07_max_time_diff(self):
        """pPoTiMaxTimeDiff is 20 ms or less (6.3.4)."""
        self.assertEqual(P_POTI_MAX_TIME_DIFF, timedelta(milliseconds=20))
        self.assertEqual(MaxTimeDiff().limit, P_POTI_MAX_TIME_DIFF)
        MaxTimeDiff(timedelta(milliseconds=5))
        with self.assertRaises(MaxTimeDiffTooLarge):
            MaxTimeDiff(timedelta(milliseconds=21))

    def test_tp_poti_tim_08_time_accuracy(self):
        """
        The station estimates its time accuracy and checks it against pPoTiMaxTimeDiff
        (6.1, 6.3.4: strictly less).
        """
        limit = MaxTimeDiff()
        self.assertIs(ClockAccuracy.known(timedelta(milliseconds=19)).meets(limit), True)
        self.assertIs(ClockAccuracy.known(timedelta(milliseconds=20)).meets(limit), False)
        self.assertIsNone(ClockAccuracy.unknown().meets(limit))
        strict = MaxTimeDiff(timedelta(milliseconds=5))
        self.assertIs(ClockAccuracy.known(timedelta(milliseconds=10)).meets(strict), False)
        self.assertEqual(SystemClock().accuracy(), ClockAccuracy.unknown())
        known = SystemClock(ClockAccuracy.known(timedelta(0)))
        self.assertIs(known.accuracy().meets(limit), True)

    def test_encodings_match_current_conversions(self):
        """
        The encodings equal the conversions in use (for instants after 2017, where the
        fixed 5 s offset is right), so moving to them is neutral.
        """
        for unix_ms in [1_767_225_600_250, 1_794_909_600_250, 1_483_228_800_000]:
            t = ItsTimestamp.from_unix_utc_micros(unix_ms * 1_000)
            self.assertEqual(t.tst_millis(), TST.set_in_normal_timestamp_milliseconds(unix_ms).msec)
            self.assertEqual(t.generation_delta_time(),
                             GenerationDeltaTime.from_timestamp(unix_ms / 1000).msec)
            TimeService.set_source(lambda ms=unix_ms: ms / 1000)
            try:
                self.assertEqual(t.timestamp_its_millis(), TimeService.timestamp_its())
            finally:
                TimeService.reset_source()
            self.assertEqual(t.time64_micros(), t.timestamp_its_millis() * 1_000)
            self.assertEqual(t.time32_secs(), t.timestamp_its_millis() // 1_000)
            self.assertEqual(ItsTimestamp.from_time64_micros(t.time64_micros()), t)
            self.assertEqual(ItsTimestamp.from_timestamp_its_millis(t.timestamp_its_millis()), t)

    def test_wrapped_encodings_resolve_near_reference(self):
        """Wrapped encodings resolve to the instant closest to a reference."""
        sent = its(2026, 11, 30, 10, 0, 0, 0)
        for delay_ms in [0, 50, 30_000]:
            received = sent.add_micros(delay_ms * 1_000)
            self.assertEqual(
                ItsTimestamp.from_generation_delta_time(sent.generation_delta_time(), received), sent)
            self.assertEqual(ItsTimestamp.from_tst(sent.tst_millis(), received), sent)
        # Received just after the GenerationDeltaTime wrap.
        before_wrap = ItsTimestamp.from_timestamp_its_millis(65_536 * 1_000_000 - 10)
        after_wrap = before_wrap.add_micros(20_000)
        self.assertEqual(ItsTimestamp.from_generation_delta_time(
            before_wrap.generation_delta_time(), after_wrap), before_wrap)
        self.assertEqual(ItsTimestamp.from_time32_secs(7).tai_micros(), 7 * US)


if __name__ == "__main__":
    unittest.main()
