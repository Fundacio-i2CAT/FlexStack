"""
Driven CA service (no T_CheckCamGen timer): the owner, a discrete-event simulation,
calls check_cam_generation at every T_CheckCamGen expiry on its own clock. Mirrors
rustflexstack::facilities::ca_basic_service::tests::
driven_service_generates_and_receives_on_the_owner_clock.
"""

import unittest
from unittest.mock import MagicMock, patch

from flexstack.facilities.ca_basic_service.ca_basic_service import CooperativeAwarenessBasicService
from flexstack.facilities.ca_basic_service.cam_transmission_management import VehicleData

from .test_cam_poti import state

T0 = 1_796_032_800_250  # the state's time (Unix ms)


class TestCaDriven(unittest.TestCase):

    def test_driven_service_generates_on_the_owner_clock(self):
        """
        CAMs are generated only at the owner's expiries, by the §6.1.2 conditions on
        the owner's clock; no timer thread is started.
        """
        btp_router = MagicMock()
        service = CooperativeAwarenessBasicService(btp_router, VehicleData(station_id=1, station_type=5))
        self.assertFalse(service.check_cam_generation(T0), "inactive")
        with patch("threading.Timer") as timer:
            service.start(driven=True)
            timer.assert_not_called()
        self.assertFalse(service.check_cam_generation(T0), "no position yet")
        service.cam_transmission_management.poti_callback(state())

        self.assertTrue(service.check_cam_generation(T0), "first CAM at once")
        self.assertEqual(btp_router.btp_data_request.call_count, 1)
        # Same state, 100 ms later: neither condition 1 (no dynamics change) nor
        # condition 2 (T_GenCam = T_GenCamMax = 1 000 ms) holds.
        self.assertFalse(service.check_cam_generation(T0 + 100))
        self.assertTrue(service.check_cam_generation(T0 + 1_000), "T_GenCamMax elapsed")
        service.stop()
        self.assertFalse(service.check_cam_generation(T0 + 2_000), "stopped")
        self.assertEqual(btp_router.btp_data_request.call_count, 2)


if __name__ == "__main__":
    unittest.main()
