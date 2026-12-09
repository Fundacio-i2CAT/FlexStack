"""
ITS-S reference position (ETSI EN 302 890-2 V2.1.1 clause 6.2).

A :class:`StationGeometry` describes the bounding box of the station, where its GNSS
antenna is, and for multi-part vehicles (trailers, articulated buses, trams, truck
combinations) the further reference points (RefPoint IDs, hitch offsets, overhangs,
angles). It provides:

- the reference-position rule of each station type (:class:`ReferenceRule`);
- the transform of an antenna position to reference point 0
  (:meth:`StationGeometry.antenna_to_reference`);
- the reference points of the station (:meth:`StationGeometry.ref_points`) and the
  checks of the data the standard requires (:meth:`StationGeometry.validate`).

Frames: the **bounding-box frame** has its origin on the ground at the centre of the
front side of the bounding box (end A for trams), x forward, y left, z up (ISO 8855).
Lengths are in metres, angles in degrees.

Positions of RefPoints other than 0 are described by their geometric relation to
RefPoint 0 (clause 6.2.2: "not expressed in terms of a WGS84 position"); this module
does not compute their WGS84 positions.

Mirrors ``rustflexstack::facilities::poti::geometry``.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field, replace
from enum import Enum
from typing import List, Optional

from .geodesy import offset_position, vehicle_to_east_north


class ReferenceRule(Enum):
    """Where the reference position of a station type is (clause 6.2)."""

    #: Ground, centre of the front side of the bounding box (6.2.2-6.2.4, 6.2.8).
    FRONT_CENTRE = "front_centre"
    #: Ground, centre of the (non-tilted) bounding box (6.2.5).
    BOX_CENTRE = "box_centre"
    #: Ground, centre of the face side of the bounding box (6.2.6).
    FACE_SIDE = "face_side"
    #: Ground position of the communication antenna (6.2.9).
    ANTENNA = "antenna"


class StationType(Enum):
    """Type of ITS-S, with the codes of the CDD TrafficParticipantType (TS 102 894-2)."""

    UNKNOWN = 0
    PEDESTRIAN = 1
    CYCLIST = 2
    MOPED = 3
    MOTORCYCLE = 4
    PASSENGER_CAR = 5
    BUS = 6
    LIGHT_TRUCK = 7
    HEAVY_TRUCK = 8
    TRAILER = 9
    SPECIAL_VEHICLE = 10
    TRAM = 11
    LIGHT_VRU_VEHICLE = 12
    ANIMAL = 13
    AGRICULTURAL = 14
    #: Static infrastructure, e.g. an R-ITS-S (TrafficParticipantType 15).
    INFRASTRUCTURE = 15

    @classmethod
    def from_code(cls, code: int) -> Optional["StationType"]:
        """From a CDD TrafficParticipantType code."""
        try:
            return cls(code)
        except ValueError:
            return None

    def code(self) -> int:
        """The CDD TrafficParticipantType code."""
        return self.value

    def reference_rule(self) -> ReferenceRule:
        """The reference-position rule of the station type (clause 6.2)."""
        # 6.2.5 motorcycles, mopeds and bicycles.
        if self in (StationType.CYCLIST, StationType.MOPED, StationType.MOTORCYCLE):
            return ReferenceRule.BOX_CENTRE
        # 6.2.6 pedestrians. Light VRU vehicles (skates, skateboards) and animals are
        # not covered by EN 302 890-2: treated as pedestrians.
        if self in (StationType.PEDESTRIAN, StationType.LIGHT_VRU_VEHICLE, StationType.ANIMAL):
            return ReferenceRule.FACE_SIDE
        # 6.2.9 R-ITS-S.
        if self is StationType.INFRASTRUCTURE:
            return ReferenceRule.ANTENNA
        # 6.2.2 cars / vans, 6.2.3 trucks and trailers with ITS-S, 6.2.4 buses, 6.2.8
        # trams. Special vehicles (6.2.7, none defined yet), agricultural and unknown
        # stations: same rule, as for road vehicles.
        return ReferenceRule.FRONT_CENTRE


class DrivingEnd(Enum):
    """Active driving end of a tram (6.2.8): the reference position follows the driver."""

    #: Driven from end A (the front of the bounding-box frame).
    A = "A"
    #: Driven from end B (the rear of the bounding-box frame).
    B = "B"


class TrailerKind(Enum):
    """Kind of a towed or articulated part (6.2.2-6.2.5, 6.2.8)."""

    #: Small or 4+ wheeled trailer, articulation of a bus or tram part: its reference
    #: is the centre of its front side (Figures 7, 13).
    BASIC = "basic"
    #: Overhanging (semi-)trailer: its reference is the overhanging turning point
    #: (Figure 14).
    OVERHANGING = "overhanging"


@dataclass(frozen=True)
class TrailerData:  # pylint: disable=too-many-instance-attributes
    """A towed / articulated part: RefPoint ID ``ref_point_id`` (6.2.2-6.2.5, 6.2.8)."""

    ref_point_id: int
    kind: TrailerKind
    #: Total length of the part (m).
    length_m: float
    width_m: Optional[float] = None
    #: HitchOffset: shift of this RefPoint from the towing RefPoint along the towing
    #: part's x axis (m, Figure 7).
    hitch_offset_m: float = 0.0
    #: FrontOverhang / RearOverhang / ExtRearOverhang of an overhanging trailer (m).
    front_overhang_m: Optional[float] = None
    rear_overhang_m: Optional[float] = None
    ext_rear_overhang_m: Optional[float] = None
    #: RefPointAngle (degrees) of this RefPoint relative to the x axis of the
    #: previous RefPoint (6.2.3), when measured.
    angle_deg: Optional[float] = None

    @classmethod
    def basic(cls, ref_point_id: int, length_m: float) -> "TrailerData":
        """A basic trailer / articulated part of ``length_m``."""
        return cls(ref_point_id, TrailerKind.BASIC, length_m)

    @classmethod
    def overhanging(cls, ref_point_id: int, front_overhang_m: float,
                    rear_overhang_m: float) -> "TrailerData":
        """An overhanging trailer: overhangs in front of / behind its turning point."""
        return cls(ref_point_id, TrailerKind.OVERHANGING, front_overhang_m + rear_overhang_m,
                   front_overhang_m=front_overhang_m, rear_overhang_m=rear_overhang_m)

    def evolve(self, **changes) -> "TrailerData":
        """A copy with ``changes``."""
        return replace(self, **changes)


@dataclass(frozen=True)
class RefPoint:
    """
    A reference point of the station (6.2): RefPoint ID 0 is the reference position;
    the others are described relative to the previous one.
    """

    id: int
    #: Distance behind the previous RefPoint along its x axis (m): the vehicle length /
    #: HitchPointOffset for ID 1, plus the HitchOffset of a trailer.
    offset_from_previous_m: float = 0.0
    #: RefPointAngle (degrees), when known.
    angle_deg: Optional[float] = None


class GeometryError(ValueError):
    """A violation of the data the standard requires for a geometry (6.2)."""

    def __init__(self, kind: str, ref_point_id: Optional[int] = None) -> None:
        super().__init__(kind if ref_point_id is None else f"{kind} (RefPoint {ref_point_id})")
        self.kind = kind
        self.ref_point_id = ref_point_id

    def __eq__(self, other: object) -> bool:
        return (isinstance(other, GeometryError) and other.kind == self.kind
                and other.ref_point_id == self.ref_point_id)

    def __hash__(self) -> int:
        return hash((self.kind, self.ref_point_id))


#: GeometryError kinds (same meaning as the Rust GeometryError variants).
REF_POINT_IDS = "ref_point_ids"
MISSING_OVERHANG = "missing_overhang"
OVERHANG_SUM = "overhang_sum"
MISSING_EXT_REAR_OVERHANG = "missing_ext_rear_overhang"
MISSING_TRAILER_ANGLE = "missing_trailer_angle"
MISSING_HITCH_POINT_OFFSET = "missing_hitch_point_offset"
DIMENSIONS = "dimensions"


@dataclass(frozen=True)
class StationGeometry:  # pylint: disable=too-many-instance-attributes
    """Geometry of an ITS-S (6.2)."""

    station_type: StationType
    #: Bounding-box length and width (m), mirrors excluded. For a tram, the length of
    #: the whole combination (6.2.8).
    length_m: float
    width_m: float
    #: GNSS antenna in the bounding-box frame (x forward from the front side, y left, z
    #: up from the ground), m. Usually x < 0.
    antenna: tuple = (0.0, 0.0, 0.0)
    #: Trams: the end the tram is driven from (6.2.8).
    driving_end: DrivingEnd = DrivingEnd.A
    #: HitchPointOffset ID 0: distance from RefPoint 0 to RefPoint 1 (rear of a rigid
    #: truck, overhanging turning point of a tractor; vehicle length by default).
    hitch_point_offset_m: Optional[float] = None
    #: Towed / articulated parts, RefPoint IDs 1, 2, ... (6.2.2-6.2.5, 6.2.8).
    trailers: List[TrailerData] = field(default_factory=list)

    def evolve(self, **changes) -> "StationGeometry":
        """A copy with ``changes``."""
        return replace(self, **changes)

    def validate(self) -> None:
        """Check the data the standard requires for this geometry (6.2); raises GeometryError."""
        def positive(v: float) -> bool:
            return math.isfinite(v) and v > 0.0

        if not positive(self.length_m) or not positive(self.width_m):
            raise GeometryError(DIMENSIONS)
        for i, t in enumerate(self.trailers):
            self._validate_trailer(i, t, positive)
        if self.trailers:
            first = self.trailers[0]
            needs_angle = self.station_type in (StationType.BUS, StationType.CYCLIST,
                                                StationType.MOPED, StationType.MOTORCYCLE)
            if needs_angle and first.angle_deg is None:
                raise GeometryError(MISSING_TRAILER_ANGLE, first.ref_point_id)
            if first.kind is TrailerKind.OVERHANGING and self.hitch_point_offset_m is None:
                raise GeometryError(MISSING_HITCH_POINT_OFFSET)

    def _validate_trailer(self, i: int, t: TrailerData, positive) -> None:
        if t.ref_point_id != i + 1:
            raise GeometryError(REF_POINT_IDS)
        if not positive(t.length_m):
            raise GeometryError(DIMENSIONS)
        if t.kind is TrailerKind.OVERHANGING:
            if t.front_overhang_m is None or t.rear_overhang_m is None:
                raise GeometryError(MISSING_OVERHANG, t.ref_point_id)
            total = t.front_overhang_m + t.rear_overhang_m + (t.ext_rear_overhang_m or 0.0)
            if abs(total - t.length_m) > 0.01:
                raise GeometryError(OVERHANG_SUM, t.ref_point_id)
        next_overhanging = (i + 1 < len(self.trailers)
                            and self.trailers[i + 1].kind is TrailerKind.OVERHANGING)
        if next_overhanging and t.ext_rear_overhang_m is None:
            raise GeometryError(MISSING_EXT_REAR_OVERHANG, t.ref_point_id)

    def reference_in_box(self) -> tuple:
        """Reference position in the bounding-box frame (x, y), clause 6.2."""
        rule = self.station_type.reference_rule()
        if rule in (ReferenceRule.FRONT_CENTRE, ReferenceRule.FACE_SIDE):
            return (0.0, 0.0) if self.driving_end is DrivingEnd.A else (-self.length_m, 0.0)
        if rule is ReferenceRule.BOX_CENTRE:
            return (-self.length_m / 2.0, 0.0)
        return (self.antenna[0], self.antenna[1])

    def lever_arm_m(self) -> float:
        """
        Horizontal distance (m) between the antenna and the reference position: the
        lever arm of the antenna -> reference transform.
        """
        rx, ry = self.reference_in_box()
        return math.hypot(rx - self.antenna[0], ry - self.antenna[1])

    def antenna_to_reference(self, latitude_deg: float, longitude_deg: float,
                             altitude_m: Optional[float], orientation_deg: float) -> tuple:
        """
        The reference position (latitude, longitude, altitude at ground) of an antenna
        position, given the orientation of the vehicle's x axis (degrees from North,
        clockwise: the vehicleOrientationAngle, or the heading when driving forwards, see
        :meth:`KinematicState.orientation_deg`). Trams driven from end B move towards -x
        of the box frame.
        """
        rx, ry = self.reference_in_box()
        dx, dy = rx - self.antenna[0], ry - self.antenna[1]
        yaw_deg = orientation_deg
        if self.station_type is StationType.TRAM and self.driving_end is DrivingEnd.B:
            yaw_deg = orientation_deg + 180.0
        d_east, d_north = vehicle_to_east_north(dx, dy, yaw_deg)
        lat, lon = offset_position(latitude_deg, longitude_deg, d_east, d_north)
        return lat, lon, None if altitude_m is None else altitude_m - self.antenna[2]

    def ref_points(self) -> List[RefPoint]:
        """
        The reference points of the station (6.2): ID 0 and, for multi-part
        stations, the hitch / turning point and the parts.
        """
        points = [RefPoint(0)]
        previous_offset = (self.hitch_point_offset_m if self.hitch_point_offset_m is not None
                           else self.length_m)
        for t in self.trailers:
            points.append(RefPoint(t.ref_point_id, previous_offset + t.hitch_offset_m, t.angle_deg))
            if t.kind is TrailerKind.BASIC:
                previous_offset = t.length_m
            else:
                previous_offset = t.rear_overhang_m if t.rear_overhang_m is not None else t.length_m
        return points
