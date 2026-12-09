"""
Path histories and traces: relative positioning (ETSI EN 302 890-2 V2.1.1 clause 5.4.4,
"as e.g. used in DENM traces").

A CDD Path (ETSI TS 102 894-2) is a list of PathPoints: the first one is an offset from
an external reference position (the CAM reference position, the DENM event position),
each next one an offset from the previous point, optionally with the travel time between
them (PathDeltaTime). :func:`chained_path` builds one from absolute waypoints;
:class:`PathHistory` records a station's trajectory.

Uses: the CAM path history (low frequency container, up to 23 points) and the DENM
detectionZonesToEventPosition (ETSI TS 103 831 clause 6.1.3.3 and Annex A: from a vehicle,
the first path is its recent trajectory with all pathDeltaTime present, the point closest
in time to the event first).

Mirrors ``rustflexstack::facilities::poti::path``.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Deque, List, Optional, Sequence

from . import units
from .geodesy import DeltaPosition, distance_m
from .state import KinematicState
from .time import ItsTimestamp


@dataclass(frozen=True)
class Waypoint:
    """An absolute position of a trajectory, with the instant it was at it."""

    time: Optional[ItsTimestamp]
    latitude_deg: float
    longitude_deg: float
    #: Height above the WGS84 ellipsoid (m).
    altitude_m: Optional[float] = None

    @classmethod
    def of(cls, state: KinematicState) -> "Waypoint":
        """The position and instant of a PoTi state."""
        return cls(state.timestamp, state.latitude_deg, state.longitude_deg, state.altitude_m)


@dataclass(frozen=True)
class PathStep:
    """
    One CDD PathPoint: the offset from the previous point (or the reference) and the
    travel time from it (s), when both instants are known.
    """

    delta: DeltaPosition
    delta_time_s: Optional[float] = None

    def to_cdd(self) -> tuple:
        """CDD encoding: ((DeltaLatitude, DeltaLongitude, DeltaAltitude), PathDeltaTime)."""
        dt = None if self.delta_time_s is None else units.path_delta_time(self.delta_time_s)
        return self.delta.to_cdd(), dt

    def to_path_point(self) -> dict:
        """The PathPoint as an asn1tools dict (pathDeltaTime omitted when unknown)."""
        (dlat, dlon, dalt), dt = self.to_cdd()
        point: dict = {"pathPosition": {"deltaLatitude": dlat, "deltaLongitude": dlon,
                                        "deltaAltitude": dalt}}
        if dt is not None:
            point["pathDeltaTime"] = dt
        return point


def chained_path(reference: Waypoint, points: Sequence[Waypoint], max_points: int,
                 with_time: bool) -> List[PathStep]:
    """
    The CDD Path from ``reference`` through ``points``, in the given order (for a path
    history or a trace: newest first, going back along the trajectory). The first step is
    relative to ``reference``, each next one to the previous point. Travel times are given
    when ``with_time`` and both instants are known. The path ends before a point whose
    offset or travel time is not representable (DeltaLatitude / DeltaLongitude beyond
    +-131 071 x 1e-7 degree, PathDeltaTime beyond 655,35 s), or after ``max_points``.
    """
    steps: List[PathStep] = []
    previous = reference
    for point in list(points)[:max_points]:
        delta = DeltaPosition.between(
            (previous.latitude_deg, previous.longitude_deg, previous.altitude_m),
            (point.latitude_deg, point.longitude_deg, point.altitude_m))
        dlat, dlon, _ = delta.to_cdd()
        if units.DELTA_LATITUDE_LONGITUDE_UNAVAILABLE in (dlat, dlon):
            break
        delta_time_s = None
        if with_time and previous.time is not None and point.time is not None:
            delta_time_s = abs(previous.time.micros_since(point.time)) / 1e6
            if units.path_delta_time(delta_time_s) is None:
                break
        steps.append(PathStep(delta, delta_time_s))
        previous = point
    return steps


class PathHistory:
    """
    The recent trajectory of a station: waypoints at least ``min_spacing_m`` apart, at
    most ``max_points`` (the oldest dropped).
    """

    def __init__(self, min_spacing_m: float, max_points: int) -> None:
        self.min_spacing_m = min_spacing_m
        self.max_points = max_points
        self._points: Deque[Waypoint] = deque()

    def record(self, point: Waypoint) -> None:
        """Record ``point`` if it is at least ``min_spacing_m`` from the last one."""
        if self._points:
            last = self._points[-1]
            if distance_m(last.latitude_deg, last.longitude_deg, point.latitude_deg,
                          point.longitude_deg) < self.min_spacing_m:
                return
        self._points.append(point)
        while len(self._points) > self.max_points:
            self._points.popleft()

    def newest_first(self, until: Optional[ItsTimestamp] = None) -> List[Waypoint]:
        """The waypoints, newest first; only those at or before ``until`` when given."""
        return [p for p in reversed(self._points)
                if until is None or p.time is None or p.time.tai_micros() <= until.tai_micros()]

    def clear(self) -> None:
        """Forget the trajectory."""
        self._points.clear()

    def __len__(self) -> int:
        return len(self._points)
