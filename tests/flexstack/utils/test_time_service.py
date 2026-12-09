import unittest
from unittest.mock import patch
from dateutil import parser
from flexstack.utils.time_service import (
    TimeService, ITS_EPOCH, ITS_EPOCH_MS, ELAPSED_SECONDS, ELAPSED_MILLISECONDS)
from flexstack.utils.static_location_service import generate_tpv_dict_with_current_timestamp
from flexstack.security.certificate_library import CertificateLibrary
from flexstack.security.ecdsa_backend import PythonECDSABackend
from flexstack.security.sign_service import SignService


class TestTimeService(unittest.TestCase):

    def test_its_epoch(self):
        # Check if ITS_EPOCH is correctly defined
        self.assertEqual(ITS_EPOCH, int(
            parser.parse("2004-01-01T00:00:00Z").timestamp()))

    def test_its_epoch_ms(self):
        # Check if ITS_EPOCH_MS is correctly defined
        self.assertEqual(ITS_EPOCH_MS, int(parser.parse(
            "2004-01-01T00:00:00Z").timestamp()*1000))

    def test_elapsed_seconds(self):
        # Check if ELAPSED_SECONDS is correctly defined
        self.assertEqual(ELAPSED_SECONDS, 5)

    def test_elapsed_milliseconds(self):
        # Check if ELAPSED_MILLISECONDS is correctly defined
        self.assertEqual(ELAPSED_MILLISECONDS, 5000)

    def test_timestamp_its(self):
        # Mock TimeService.time to return a fixed time
        fixed_time = parser.parse("2023-01-01T12:00:00Z").timestamp()
        with patch.object(TimeService, 'time', return_value=fixed_time):
            its_timestamp = TimeService.timestamp_its()
            expected_its_timestamp = int((fixed_time - ITS_EPOCH + 5) * 1000)
            self.assertEqual(its_timestamp, expected_its_timestamp)

    def test_2007_standard_example(self):
        time_2007 = parser.parse("2007-01-01T00:00:00Z").timestamp()
        its_timestamp = int(
            (time_2007 - parser.parse("2004-01-01T00:00:00Z").timestamp() + 1) * 1000)
        self.assertEqual(its_timestamp, 94_694_401_000)

    def test_installed_source_drives_every_clock_read(self):
        """
        A source installed with set_source drives the clock reads of the stack
        (mirrors RustFlexstack tests/time_source.rs).
        """
        fixed = 1_767_225_600.25  # 2026-01-01T00:00:00.250Z
        TimeService.set_source(lambda: fixed)
        try:
            self.assertEqual(TimeService.time(), fixed)
            its_ms = int((fixed - ITS_EPOCH + ELAPSED_SECONDS) * 1000)
            self.assertEqual(TimeService.timestamp_its(), its_ms)
            backend = PythonECDSABackend()
            sign = SignService(backend, CertificateLibrary(backend, [], [], []))
            self.assertEqual(sign.now_its_us(), its_ms * 1000)
            tpv = generate_tpv_dict_with_current_timestamp(41.0, 2.0)
            self.assertEqual(tpv["time"], "2026-01-01T00:00:00.250Z")
        finally:
            TimeService.reset_source()
        self.assertGreater(TimeService.time(), fixed, "back on the system clock")
