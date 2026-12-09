from __future__ import annotations
import logging

from ..poti import units as poti_units
from .ldm_maintenance import LDMMaintenance
from .ldm_service import LDMService
from .if_ldm_3 import InterfaceLDM3
from .if_ldm_4 import InterfaceLDM4


class LDMFacility:
    """
    Class specified in the ETSI ETSI EN 302 895 V1.1.1 (2014-09).

    The LDM collects, qualifies (ensures that it is valid and from an authorized source) and stores data received from
    other ITS-Ss. The LDM may also collect, qualify and store information from other sources such as traffic information
    providers, or from its own sensors and applications.

    Attributes
    ----------
    area_of_maintenance : List[int, int, int]
        The area of maintenance is a 2D area that defines the area in which the LDM is responsible for storing and
        maintaining data. Expected format is AreaOfInterest as specified in ETSI EN 302 894 V1.1.1 (2014-09),
        Annex B (normative) ITS LDM Interface Messages Specified in ASN.1.
    """

    def __init__(
        self,
        ldm_maintenance: LDMMaintenance,
        ldm_service: LDMService,
    ) -> None:
        self.logging = logging.getLogger("local_dynamic_map")
        self.logging.info("LDM Facility Started!")

        self.ldm_maintenance = ldm_maintenance
        self.ldm_service = ldm_service

        # TODO: Add if_ldm_1 and if_ldm_2
        # self.if_ldm_1 = InterfaceLDM1(self.ldm_service)
        # self.if_ldm_2 = InterfaceLDM2(self.ldm_service)
        self.if_ldm_3 = InterfaceLDM3(self.ldm_service)
        self.if_ldm_4 = InterfaceLDM4(self.ldm_service)

    def update_area_from_poti(self, state) -> None:
        """
        Move the area of maintenance to the station's position (a PoTi
        :class:`~flexstack.facilities.poti.KinematicState`), keeping its shape. Mirrors
        RustFlexstack ``LdmFacility::update_area_from_poti``.
        """
        self.ldm_maintenance.update_area_center(poti_units.latitude(state.latitude_deg),
                                                poti_units.longitude(state.longitude_deg))

    def maintain(self) -> None:
        """
        Run one maintenance cycle now (ETSI EN 302 895 V1.1.1 (2014-09), clause 5.3.2):
        expired records and records outside the area of maintenance are removed, then the
        subscriptions are attended. For an LDM driven by its owner (discrete-event
        simulation, tests), built with the "Reactive" maintenance and service: the owner
        calls this periodically on its own clock (the "Thread" variants do every second).
        Record validity and notification intervals are read from the stack's time source
        (:class:`flexstack.utils.time_service.TimeService`).

        Mirrors ``LdmFacility::maintain`` of RustFlexstack.
        """
        self.ldm_maintenance.collect_trash()
        self.ldm_service.attend_subscriptions()
