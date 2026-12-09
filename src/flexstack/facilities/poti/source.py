"""
Position inputs of the PoTi entity.

Every input produces :class:`PositionMeasurement` objects through a
:class:`PositionSource`, which declares the :class:`ConfidenceLevel` of the
uncertainties it reports, so other inputs (odometry, IMU, RTK receivers, a simulator)
can be added without touching the entity. The first source is gpsd
(:class:`TpvSource`).

Mirrors ``rustflexstack::facilities::poti::source``.
"""

from __future__ import annotations

import math
from abc import ABC, abstractmethod
from dataclasses import dataclass, field, replace
from datetime import timedelta
from typing import Optional, Union

from .state import ConfidenceLevel, Dynamics, Motion
from .time import ItsTimestamp, TimeError, TimeSample


@dataclass(frozen=True)
class AxesUncertainty:
    """Per-axis horizontal errors (m), East (longitude) and North (latitude)."""

    east_m: float
    north_m: float


@dataclass(frozen=True)
class EllipseUncertainty:
    """A horizontal uncertainty ellipse (m, degrees from North clockwise)."""

    semi_major_m: float
    semi_minor_m: float
    orientation_deg: float


HorizontalUncertainty = Union[AxesUncertainty, EllipseUncertainty]


@dataclass(frozen=True)
class PositionMeasurement:  # pylint: disable=too-many-instance-attributes
    """
    A position measurement of the GNSS antenna (or other sensor), as delivered by a
    source. Quantities refer to the acquisition time.
    """

    #: Acquisition time; None: the time of reception (station clock).
    time: Optional[ItsTimestamp]
    latitude_deg: float
    longitude_deg: float
    #: Height above the WGS84 ellipsoid (m) (6.1: never MSL).
    altitude_hae_m: Optional[float] = None
    #: Horizontal speed (m/s) and heading of the horizontal velocity (degrees).
    speed_mps: Optional[float] = None
    heading_deg: Optional[float] = None
    #: Vertical speed, positive upwards (m/s).
    vertical_speed_mps: Optional[float] = None
    horizontal_uncertainty: Optional[HorizontalUncertainty] = None
    vertical_uncertainty_m: Optional[float] = None
    speed_uncertainty_mps: Optional[float] = None
    heading_uncertainty_deg: Optional[float] = None
    #: Orientation, accelerations, rotational velocities and curvature when the source
    #: has them (IMU, vehicle bus, dual antenna); ``motion.confidence`` holds their
    #: uncertainties at ``level``.
    motion: Motion = field(default_factory=Motion)
    #: Level of all the uncertainties above.
    level: ConfidenceLevel = ConfidenceLevel.PERCENT_95

    def with_velocity_enu(self, east: float, north: float, up: float) -> "PositionMeasurement":
        """
        Set the velocity from its East / North / Up components (m/s): the horizontal
        speed is the length of the horizontal velocity vector, the heading its
        orientation from North clockwise, the vertical speed its upward component
        (EN 302 890-2 6.1). The heading is unset at standstill.
        """
        speed = math.hypot(east, north)
        heading = math.degrees(math.atan2(east, north)) % 360.0 if speed > 0.0 else None
        return replace(self, speed_mps=speed, heading_deg=heading, vertical_speed_mps=up)

    def evolve(self, **changes) -> "PositionMeasurement":
        """A copy with ``changes``."""
        return replace(self, **changes)


@dataclass(frozen=True)
class MotionMeasurement:
    """
    A measurement of the motion sensors (odometry, IMU, vehicle bus) without a
    position: what PoTi dead reckons with between, and in the absence of, position
    fixes (6.1).
    """

    #: Acquisition time; None: the time of reception (station clock).
    time: Optional[ItsTimestamp]
    #: Speed over ground of the vehicle (m/s), e.g. from the wheel odometry.
    speed_mps: Optional[float] = None
    speed_uncertainty_mps: Optional[float] = None
    #: Yaw rate (``motion.dynamics.yaw_rate_dps``), accelerations, attitude and drive
    #: direction, with their uncertainties at ``level``.
    motion: Motion = field(default_factory=Motion)
    level: ConfidenceLevel = ConfidenceLevel.PERCENT_95

    @classmethod
    def odometry(cls, time: Optional[ItsTimestamp], speed_mps: float,
                 yaw_rate_dps: Optional[float] = None) -> "MotionMeasurement":
        """A measurement of the speed and yaw rate (deg/s, positive left) only."""
        return cls(time, speed_mps, motion=Motion(dynamics=Dynamics(yaw_rate_dps=yaw_rate_dps)))

    def evolve(self, **changes) -> "MotionMeasurement":
        """A copy with ``changes``."""
        return replace(self, **changes)


class PositionSource(ABC):  # pylint: disable=too-few-public-methods
    """A source of position measurements."""

    @abstractmethod
    def confidence_level(self) -> ConfidenceLevel:
        """Level of the uncertainties this source reports."""


class StaticSource(PositionSource):
    """
    A station that does not move: an R-ITS-S, whose reference position is the ground
    position of its antenna (EN 302 890-2 6.2.9; a surveyed position), or a fixed test
    position. Its measurements are that position, standing still, with the uncertainty of
    the survey (95 %). Mirrors ``rustflexstack::facilities::poti::StaticSource``.
    """

    def __init__(self, latitude_deg: float, longitude_deg: float,
                 altitude_hae_m: Optional[float] = None,
                 horizontal_uncertainty_m: Optional[float] = None,
                 vertical_uncertainty_m: Optional[float] = None) -> None:
        """``horizontal_uncertainty_m`` / ``vertical_uncertainty_m``: 95 % radius and
        interval of the surveyed position (None: unknown)."""
        self.latitude_deg = latitude_deg
        self.longitude_deg = longitude_deg
        self.altitude_hae_m = altitude_hae_m
        self.horizontal_uncertainty_m = horizontal_uncertainty_m
        self.vertical_uncertainty_m = vertical_uncertainty_m

    def confidence_level(self) -> ConfidenceLevel:
        return ConfidenceLevel.PERCENT_95

    def measure(self, time: Optional[ItsTimestamp] = None) -> PositionMeasurement:
        """A measurement at ``time`` (None: the station clock): the position, speed 0
        (exactly), no heading."""
        r = self.horizontal_uncertainty_m
        return PositionMeasurement(
            time=time, latitude_deg=self.latitude_deg, longitude_deg=self.longitude_deg,
            altitude_hae_m=self.altitude_hae_m, speed_mps=0.0, speed_uncertainty_mps=0.0,
            vertical_speed_mps=0.0,
            horizontal_uncertainty=None if r is None else EllipseUncertainty(r, r, 0.0),
            vertical_uncertainty_m=self.vertical_uncertainty_m, level=self.confidence_level())


class NoFix:  # pylint: disable=too-few-public-methods
    """A TPV report without fix (mode 0 / 1, or no latitude / longitude)."""

    def __eq__(self, other: object) -> bool:
        return isinstance(other, NoFix)

    def __hash__(self) -> int:
        return hash(NoFix)


class TpvSource(PositionSource):
    """
    gpsd TPV reports as PoTi measurements.

    ======================  ==========================================================
    TPV                     measurement
    ======================  ==========================================================
    time                    acquisition time: the fix epoch computed by the receiver
                            in GNSS time (UTC, second 60 in a leap second)
    lat, lon                antenna position
    altHAE                  height above the ellipsoid (alt / altMSL are not used)
    speed, track, climb     horizontal speed, heading, vertical speed
    epx, epy                horizontal uncertainty per axis (East, North)
    epv, eps, epd           vertical, speed and heading uncertainty
    ======================  ==========================================================

    gpsd does not know the confidence of its error estimates: every ep* field is
    documented as "Certainty unknown", "guessed to be 95% confidence, may also be 50%, one
    sigma, or two sigma confidence" (gpsd_json(5)); it depends on the receiver. The
    default takes them as 95 % values, per axis for epx / epy
    (:attr:`ConfidenceLevel.PERCENT_95_PER_AXIS`); a receiver calibrated by
    a static test (RustFlexstack's ``gpsd_error_calibration`` example) is configured with
    its level and a scale factor applied to every ep*.

    The state's timestamp, and so a CAM's generationDeltaTime, is the fix epoch,
    whatever the station clock reads and however late the report arrives: receivers get
    the instant the position was measured. The arrival latency matters only for
    synchronising the station clock (:meth:`time_sample`, :data:`TPV_SYNC_LATENCY_BOUND`).
    """

    def __init__(self, level: ConfidenceLevel = ConfidenceLevel.PERCENT_95_PER_AXIS,
                 scale: float = 1.0) -> None:
        """A receiver whose ep* values, multiplied by ``scale``, are uncertainties at
        ``level`` (default: gpsd's guess, 95 % per axis, unscaled)."""
        self.level = level
        self.scale = scale

    def confidence_level(self) -> ConfidenceLevel:
        return self.level

    def time_sample(self, report: dict, local_unix_us: int) -> Optional[TimeSample]:
        """A time sample from a gpsd PPS or TPV report (5.4.6), see :func:`_time_sample`."""
        return _time_sample(report, local_unix_us)

    def report(self, tpv: dict) -> Union[PositionMeasurement, NoFix, None]:
        """
        One gpsd report (decoded JSON): a measurement, :class:`NoFix`, or None when it
        is not a TPV report.
        """
        if tpv.get("class") != "TPV":
            return None
        if "lat" not in tpv or "lon" not in tpv or tpv.get("mode", 0) < 2:
            return NoFix()
        horizontal = None
        if "epx" in tpv and "epy" in tpv:
            horizontal = AxesUncertainty(float(tpv["epx"]) * self.scale,
                                         float(tpv["epy"]) * self.scale)
        time = None
        if "time" in tpv:
            try:
                time = ItsTimestamp.parse_iso8601_utc(tpv["time"])
            except TimeError:
                time = None

        def num(key: str) -> Optional[float]:
            return float(tpv[key]) if key in tpv else None

        def ep(key: str) -> Optional[float]:
            value = num(key)
            return None if value is None else value * self.scale

        return PositionMeasurement(
            time=time,
            latitude_deg=float(tpv["lat"]),
            longitude_deg=float(tpv["lon"]),
            altitude_hae_m=num("altHAE"),
            speed_mps=num("speed"),
            heading_deg=num("track"),
            vertical_speed_mps=num("climb"),
            horizontal_uncertainty=horizontal,
            vertical_uncertainty_m=ep("epv"),
            speed_uncertainty_mps=ep("eps"),
            heading_uncertainty_deg=ep("epd"),
            level=self.confidence_level(),
        )


#: Station clock synchronisation from TPV reports only (5.4.6): the assumed bound of
#: the time between a fix epoch and the arrival of its report. A receiver delivers a fix
#: tens to hundreds of milliseconds after its epoch, so a TPV time sample can claim half
#: this bound as accuracy (250 ms): above pPoTiMaxTimeDiff (20 ms). A station clock
#: within 20 ms needs PPS samples, or a host clock disciplined by GNSS + PPS (e.g.
#: chrony) read through :class:`SystemClock` with its accuracy. Position timestamps are
#: not affected (they are the fix epoch, see :class:`TpvSource`).
TPV_SYNC_LATENCY_BOUND = timedelta(milliseconds=500)


def _time_sample(report: dict, local_unix_us: int) -> Optional[TimeSample]:
    """
    A time sample for a GNSS-disciplined station clock (5.4.6) from a gpsd
    report (decoded JSON) received when the local clock read ``local_unix_us``:

    - ``PPS``: the GNSS time of the pulse (``real_sec``, ``real_nsec``, UTC) and the
      local clock at the pulse (``clock_sec``, ``clock_nsec``), with the uncertainty
      2^``precision`` s (1 us when absent);
    - ``TPV`` with a fix (``mode`` >= 2): the fix epoch (``time``) against the arrival
      time less half :data:`TPV_SYNC_LATENCY_BOUND`, with the uncertainty ``ept`` + half
      the bound.

    UTC times are converted to ITS time (TAI) through the leap-second table, so the
    station clock does not follow the steps of UTC (5.4.6 NOTE). None for other
    reports and reports without the fields.
    """
    try:
        if report.get("class") == "PPS":
            real_us = int(report["real_sec"]) * 1_000_000 + round(float(report["real_nsec"]) / 1_000)
            clock_us = int(report["clock_sec"]) * 1_000_000 + round(float(report["clock_nsec"]) / 1_000)
            precision = report.get("precision")
            uncertainty = (timedelta(microseconds=1) if precision is None
                           else timedelta(seconds=2.0 ** float(precision)))
            return TimeSample(ItsTimestamp.from_unix_utc_micros(real_us), clock_us, uncertainty)
        if report.get("class") == "TPV" and report.get("mode", 0) >= 2 and "time" in report:
            gnss = ItsTimestamp.parse_iso8601_utc(report["time"])
            ept = timedelta(seconds=max(0.0, float(report.get("ept", 0.0))))
            half = TPV_SYNC_LATENCY_BOUND / 2
            local = max(0, local_unix_us - (half // timedelta(microseconds=1)))
            return TimeSample(gnss, local, ept + half)
    except (KeyError, ValueError, TimeError):
        return None
    return None
