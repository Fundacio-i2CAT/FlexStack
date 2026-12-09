"""
Kinematic state and confidences of the PoTi entity (ETSI EN 302 890-2 V2.1.1 clauses
5.4.2, 6.1 and 6.3).

SI units and degrees; confidences at 95 % (6.3.2), converted from the
level their source declares (:class:`ConfidenceLevel`).

Mirrors ``rustflexstack::facilities::poti::state``.
"""

from __future__ import annotations

from dataclasses import dataclass, field, fields, replace
from enum import Enum
from typing import List, Optional

from . import units
from .geometry import RefPoint, StationType
from .time import ItsTimestamp

#: 1D 95 % / 1 sigma: the 97,5 % quantile of the normal distribution.
K_1D_95 = 1.959_963_985
#: 2D 95 % / 1 sigma: sqrt(chi2_2(0,95)) = sqrt(-2 ln 0,05).
K_2D_95 = 2.447_746_831


class ConfidenceLevel(Enum):
    """Confidence level of the uncertainties a position source reports."""

    #: Standard deviations (1 sigma, normal errors).
    ONE_SIGMA = "one_sigma"
    #: 95 % values per axis (marginal; e.g. gpsd epx / epy): a 2D ellipse built from
    #: them is scaled by K_2D_95 / K_1D_95 (about 1,249) to contain the position with
    #: 95 % probability.
    PERCENT_95_PER_AXIS = "percent_95_per_axis"
    #: 95 % intervals, and 95 % ellipses for 2D quantities.
    PERCENT_95 = "percent_95"

    def interval_95(self, value: float) -> float:
        """A 1D uncertainty as a 95 % confidence value."""
        return value * K_1D_95 if self is ConfidenceLevel.ONE_SIGMA else value

    def ellipse_95(self, semi_axis: float) -> float:
        """A semi-axis of a horizontal uncertainty as a semi-axis of the 95 % ellipse."""
        if self is ConfidenceLevel.ONE_SIGMA:
            return semi_axis * K_2D_95
        if self is ConfidenceLevel.PERCENT_95_PER_AXIS:
            return semi_axis * K_2D_95 / K_1D_95
        return semi_axis


@dataclass(frozen=True)
class PosConfidenceEllipse:
    """
    Horizontal position confidence ellipse at 95 % (6.3.2.1, CDD
    PositionConfidenceEllipse). The semi-minor axis may exceed the semi-major one.
    """

    semi_major_m: float
    semi_minor_m: float
    #: Orientation of the semi-major axis from WGS84 North, clockwise, [0, 360).
    orientation_deg: float = 0.0

    @classmethod
    def circle(cls, r: float) -> "PosConfidenceEllipse":
        """A circle of radius ``r``."""
        return cls(r, r, 0.0)

    def inflated(self, d: float) -> "PosConfidenceEllipse":
        """
        The ellipse grown by ``d`` metres on both axes: a conservative bound of the sum
        with an error of at most ``d`` in any direction (6.3.1 allows any enclosing
        ellipse).
        """
        return PosConfidenceEllipse(self.semi_major_m + d, self.semi_minor_m + d,
                                    self.orientation_deg)

    def to_cdd(self) -> tuple:
        """CDD encoding: (semiMajorAxisLength, semiMinorAxisLength, semiMajorAxisOrientation)."""
        return (units.semi_axis_length(self.semi_major_m),
                units.semi_axis_length(self.semi_minor_m),
                units.wgs84_angle(self.orientation_deg))


@dataclass(frozen=True)
class StateConfidence:
    """Confidences of a kinematic state, all at 95 % (6.3.2); None: unavailable."""

    horizontal: Optional[PosConfidenceEllipse] = None
    vertical_m: Optional[float] = None
    speed_mps: Optional[float] = None
    #: Interpreted modulo 360 degrees (6.3.2.4).
    heading_deg: Optional[float] = None


# ── Release 2 quantities (6.1, 6.3.2.5) ───────────────────────────────────────

class DriveDirection(Enum):
    """Direction of travel relative to the vehicle's x axis (CDD DriveDirection)."""

    FORWARD = "forward"
    BACKWARD = "backward"


@dataclass(frozen=True)
class Attitude:
    """
    Vehicle orientation (6.1): the vehicle coordinate system (ISO 8855)
    relative to the ground plane of the WGS84 ellipsoid. Differs from the heading,
    which is the direction of the horizontal velocity (e.g. reversing, sliding).
    """

    #: vehicleOrientationAngle: the x axis from WGS84 North, clockwise, [0, 360).
    yaw_deg: float
    #: Angle between the ground plane and the x axis, positive nose down.
    pitch_deg: Optional[float] = None
    #: Angle between the ground plane and the y axis, positive rolling right.
    roll_deg: Optional[float] = None


@dataclass(frozen=True)
class Dynamics:  # pylint: disable=too-many-instance-attributes
    """
    Accelerations and rotational velocities in the vehicle coordinate system (ISO 8855:
    x forward, y left, z up) at the centre of gravity of the empty vehicle (6.1).
    Rotational velocities are the same at every point of a rigid body;
    accelerations are taken as delivered for the centre of gravity (the source's
    responsibility).
    """

    #: Positive forward (m/s2).
    longitudinal_acceleration_mps2: Optional[float] = None
    #: Positive to the left (m/s2).
    lateral_acceleration_mps2: Optional[float] = None
    #: Positive upwards (m/s2).
    vertical_acceleration_mps2: Optional[float] = None
    #: About z, positive anticlockwise seen from above, i.e. turning left (deg/s).
    yaw_rate_dps: Optional[float] = None
    #: About y, positive nose down (deg/s).
    pitch_rate_dps: Optional[float] = None
    #: About x, positive rolling right (deg/s).
    roll_rate_dps: Optional[float] = None


@dataclass(frozen=True)
class Curvature:
    """Curvature of the movement of reference point 0 (6.1)."""

    #: 1 / radius (1/m) on the ellipsoid, positive for left turns.
    per_m: float
    #: Derived from the yaw rate (CDD CurvatureCalculationMode yawRateUsed).
    from_yaw_rate: bool


@dataclass(frozen=True)
class MotionConfidence:  # pylint: disable=too-many-instance-attributes
    """
    Confidences of the release 2 quantities, at 95 % (6.3.2.5); in a
    :class:`PositionMeasurement`, uncertainties at the measurement's level.
    """

    yaw_deg: Optional[float] = None
    pitch_deg: Optional[float] = None
    roll_deg: Optional[float] = None
    longitudinal_acceleration_mps2: Optional[float] = None
    lateral_acceleration_mps2: Optional[float] = None
    vertical_acceleration_mps2: Optional[float] = None
    yaw_rate_dps: Optional[float] = None
    pitch_rate_dps: Optional[float] = None
    roll_rate_dps: Optional[float] = None
    curvature_per_m: Optional[float] = None

    def to_95(self, level: ConfidenceLevel) -> "MotionConfidence":
        """Every uncertainty as a 95 % confidence value (``level`` -> 95 %)."""
        values = {f.name: getattr(self, f.name) for f in fields(self)}
        return MotionConfidence(**{name: None if value is None else level.interval_95(value)
                                   for name, value in values.items()})

    def evolve(self, **changes) -> "MotionConfidence":
        """A copy with ``changes``."""
        return replace(self, **changes)


@dataclass(frozen=True)
class Motion:
    """
    Orientation, accelerations, rotational velocities and curvature of a state
    (release 2, all optional) with their confidences.
    """

    drive_direction: Optional[DriveDirection] = None
    attitude: Optional[Attitude] = None
    dynamics: Dynamics = field(default_factory=Dynamics)
    curvature: Optional[Curvature] = None
    confidence: MotionConfidence = field(default_factory=MotionConfidence)

    def evolve(self, **changes) -> "Motion":
        """A copy with ``changes``."""
        return replace(self, **changes)


def orientation_deg(motion: Motion, heading_deg: Optional[float]) -> Optional[float]:
    """
    Orientation of the vehicle's x axis from a :class:`Motion` and a heading: the
    attitude's yaw, else the heading (+180 degrees when driving backwards).
    """
    if motion.attitude is not None:
        return motion.attitude.yaw_deg % 360.0
    if heading_deg is None:
        return None
    if motion.drive_direction is DriveDirection.BACKWARD:
        return (heading_deg + 180.0) % 360.0
    return heading_deg


class UnreliabilityKind(Enum):
    """Why a state is not reliable (6.1: PoTi detects unreliable information)."""

    #: The position source reports no fix.
    NO_FIX = "no_fix"
    #: The state is older than the configured maximum age.
    STALE = "stale"
    #: The station clock error reaches pPoTiMaxTimeDiff (6.3.4).
    CLOCK_ACCURACY = "clock_accuracy"
    #: The horizontal confidence exceeds the configured limit.
    CONFIDENCE_LIMIT = "confidence_limit"
    #: Dead reckoning has lasted longer than the configured limit.
    DEAD_RECKONING_LIMIT = "dead_reckoning_limit"
    #: Reactivated and not validated yet by fresh measurements (5.4.2 NOTE 2).
    NOT_VALIDATED = "not_validated"


@dataclass(frozen=True)
class Unreliability:
    """Why a state is not reliable; ``age_ms`` for STALE, ``duration_ms`` for
    DEAD_RECKONING_LIMIT."""

    kind: UnreliabilityKind
    age_ms: Optional[int] = None
    duration_ms: Optional[int] = None


@dataclass(frozen=True)
class KinematicState:  # pylint: disable=too-many-instance-attributes
    """
    The kinematic state of the ITS-S at reference point 0 (6.1, 6.2), at one instant
    (``timestamp``).
    """

    #: Instant all fields refer to.
    timestamp: ItsTimestamp
    #: Acquisition time of the measurement the state comes from; differs from
    #: ``timestamp`` for a predicted state (:meth:`Poti.state_at`).
    measured_at: ItsTimestamp
    station_type: StationType
    #: WGS84 latitude / longitude of reference point 0 (degrees).
    latitude_deg: float
    longitude_deg: float
    #: Height above the WGS84 ellipsoid of reference point 0 (m), never MSL.
    altitude_m: Optional[float] = None
    #: Length of the horizontal velocity vector (m/s).
    horizontal_speed_mps: Optional[float] = None
    #: Positive upwards (m/s).
    vertical_speed_mps: Optional[float] = None
    #: Orientation of the horizontal velocity vector from North, clockwise.
    heading_deg: Optional[float] = None
    confidence: StateConfidence = field(default_factory=StateConfidence)
    #: Orientation, accelerations, rotational velocities and curvature (release 2),
    #: with their 95 % confidences.
    motion: Motion = field(default_factory=Motion)
    #: Set while the state is dead reckoned, i.e. not from a position fix:
    #: the acquisition time of the last fix.
    dead_reckoned_since: Optional[ItsTimestamp] = None
    #: The station's reference points (ID 0 first).
    ref_points: List[RefPoint] = field(default_factory=list)
    #: None when reliable (evaluated when the state is handed out).
    unreliable: Optional[Unreliability] = None

    def is_reliable(self) -> bool:
        """Whether the state is reliable (no :class:`Unreliability`)."""
        return self.unreliable is None

    def orientation_deg(self) -> Optional[float]:
        """
        Orientation of the vehicle's x axis (degrees from North, clockwise): the
        attitude's vehicleOrientationAngle when known, otherwise the heading, reversed
        when driving backwards (6.1: orientation differs from heading).
        """
        return orientation_deg(self.motion, self.heading_deg)

    def network_position(self) -> "NetworkPosition":
        """
        NF-SAP view (EN 302 890-2 Table 2): what the networking & transport layer
        (GeoNetworking) gets.
        """
        return NetworkPosition(self.timestamp, self.latitude_deg, self.longitude_deg,
                               self.confidence.horizontal, self.horizontal_speed_mps,
                               self.heading_deg, self.is_reliable())

    def security_position(self) -> "SecurityPosition":
        """SF-SAP view (EN 302 890-2 Table 3): what the security entity gets."""
        return SecurityPosition(self.timestamp, self.latitude_deg, self.longitude_deg,
                                self.altitude_m)

    def evolve(self, **changes) -> "KinematicState":
        """A copy with ``changes``."""
        return replace(self, **changes)


@dataclass(frozen=True)
class NetworkPosition:  # pylint: disable=too-many-instance-attributes
    """
    NF-SAP data (EN 302 890-2 Table 2): timestamp, latitude, longitude and the
    horizontal position confidence (mandatory); speed and heading added for the
    GeoNetworking long position vector.
    """

    timestamp: ItsTimestamp
    latitude_deg: float
    longitude_deg: float
    horizontal: Optional[PosConfidenceEllipse] = None
    speed_mps: Optional[float] = None
    heading_deg: Optional[float] = None
    reliable: bool = True

    def pai(self, its_gn_pai_interval_m: float) -> bool:
        """
        GeoNetworking position accuracy indicator (ETSI EN 302 636-4-1): set when the
        semi-major confidence is below ``itsGnPaiInterval / 2``. The larger axis is
        used, as PoTi allows the semi-minor axis to exceed the semi-major one (EN 302
        890-2 6.3.2.1 NOTE 1). Unset without confidence or when the state is unreliable.
        """
        if not self.reliable or self.horizontal is None:
            return False
        return max(self.horizontal.semi_major_m, self.horizontal.semi_minor_m) < its_gn_pai_interval_m / 2


@dataclass(frozen=True)
class SecurityPosition:
    """
    SF-SAP data (EN 302 890-2 Table 3): timestamp, latitude, longitude (mandatory) and
    altitude (optional), e.g. for the IEEE 1609.2 generationTime / generationLocation.
    """

    timestamp: ItsTimestamp
    latitude_deg: float
    longitude_deg: float
    altitude_m: Optional[float] = None
