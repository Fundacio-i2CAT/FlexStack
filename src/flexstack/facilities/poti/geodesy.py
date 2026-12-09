"""
WGS84 geodesy of the PoTi entity (ETSI EN 302 890-2 V2.1.1 clauses 5.4.4, 6.1 and
6.3.3.1).

- :func:`distance_m`: distance between two absolute positions with the radii of
  curvature of the WGS84 ellipsoid. Within 0,001 % of the geodesic for ITS ranges
  (tested against GeographicLib), well inside the 0,55 % of clause 6.3.3.1; a sphere
  of 6 371 km is 0,56 % off along a meridian at the equator.
- :func:`local_tangent_plane`: exact East-North-Up coordinates of a position relative
  to an origin (ECEF -> ENU), the "local tangent plane" method recommended by clause
  5.4.4 for relevance areas (ETSI EN 302 931).
- :func:`offset_position`: a position moved by metric East / North offsets.
- Reference coordinate system conversion (5.4.4): the vehicle coordinate
  system (ISO 8855, x forward, y left) <-> local East / North
  (:func:`vehicle_to_east_north`, :func:`east_north_to_vehicle`), a WGS84 position <->
  vehicle coordinates of a station (:func:`to_vehicle_frame`,
  :func:`from_vehicle_frame`) and relative positions as in DeltaReferencePosition
  (:class:`DeltaPosition`, e.g. DENM traces). ITRF14 / ETRS89 are not converted: WGS84
  is taken as aligned with the current ITRF (6.1 NOTE 4); the ETRS89 drift (6.1 NOTE
  7) matters with augmentation services only.

Mirrors ``rustflexstack::facilities::poti::geodesy``.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Optional

from . import units

#: WGS84 semi-major axis (m).
WGS84_A = 6_378_137.0
#: WGS84 flattening.
WGS84_F = 1.0 / 298.257_223_563
#: WGS84 first eccentricity squared.
WGS84_E2 = WGS84_F * (2.0 - WGS84_F)


def radii_of_curvature(lat_rad: float) -> tuple:
    """Meridian (M) and prime-vertical (N) radii of curvature at latitude ``lat_rad``."""
    s = math.sin(lat_rad)
    w = 1.0 - WGS84_E2 * s * s
    n = WGS84_A / math.sqrt(w)
    m = WGS84_A * (1.0 - WGS84_E2) / (w * math.sqrt(w))
    return m, n


def _wrap_longitude_deg(d: float) -> float:
    """Longitude difference normalised to (-180, 180]."""
    w = (d + 180.0) % 360.0 - 180.0
    return 180.0 if w == -180.0 else w


def distance_m(lat1_deg: float, lon1_deg: float, lat2_deg: float, lon2_deg: float) -> float:
    """
    Distance in metres between two WGS84 positions (degrees), on the ellipsoid with the
    radii of curvature at the mean latitude (EN 302 890-2 6.3.3.1). Meant for ITS
    ranges (up to some tens of km).
    """
    p1, p2 = math.radians(lat1_deg), math.radians(lat2_deg)
    pm = (p1 + p2) / 2.0
    m, n = radii_of_curvature(pm)
    d_north = (p2 - p1) * m
    d_east = math.radians(_wrap_longitude_deg(lon2_deg - lon1_deg)) * n * math.cos(pm)
    return math.hypot(d_north, d_east)


def to_ecef(lat_deg: float, lon_deg: float, alt_m: float) -> tuple:
    """ECEF coordinates (m) of a WGS84 position (degrees, height above the ellipsoid)."""
    lat, lon = math.radians(lat_deg), math.radians(lon_deg)
    _, n = radii_of_curvature(lat)
    return ((n + alt_m) * math.cos(lat) * math.cos(lon),
            (n + alt_m) * math.cos(lat) * math.sin(lon),
            (n * (1.0 - WGS84_E2) + alt_m) * math.sin(lat))


def local_tangent_plane(origin: tuple, point: tuple) -> tuple:  # pylint: disable=too-many-locals
    """
    East, North, Up (m) of a position in the local tangent plane at ``origin`` (both
    (latitude, longitude, height above the ellipsoid) in degrees / m), EN 302 890-2 5.4.4.
    """
    ox, oy, oz = to_ecef(*origin)
    px, py, pz = to_ecef(*point)
    dx, dy, dz = px - ox, py - oy, pz - oz
    lat, lon = math.radians(origin[0]), math.radians(origin[1])
    sl, cl, so, co = math.sin(lat), math.cos(lat), math.sin(lon), math.cos(lon)
    east = -so * dx + co * dy
    north = -sl * co * dx - sl * so * dy + cl * dz
    up = cl * co * dx + cl * so * dy + sl * dz
    return east, north, up


def offset_position(lat_deg: float, lon_deg: float, d_east_m: float, d_north_m: float) -> tuple:
    """
    The position ``d_east_m`` East and ``d_north_m`` North of (lat, lon) (degrees), with
    the radii of curvature at the start latitude (offsets of metres to kilometres:
    reference-point shifts, short predictions).
    """
    lat = math.radians(lat_deg)
    m, n = radii_of_curvature(lat)
    new_lat = lat_deg + math.degrees(d_north_m / m)
    new_lon = lon_deg + math.degrees(d_east_m / (n * math.cos(lat)))
    return new_lat, _wrap_longitude_deg(new_lon)


# ── Reference coordinate system conversion (5.4.4) ─────────────────────────────

def vehicle_to_east_north(x: float, y: float, yaw_deg: float) -> tuple:
    """
    East / North (m) of a vector given in the vehicle coordinate system (ISO 8855:
    ``x`` forward, ``y`` left) of a vehicle whose x axis points ``yaw_deg`` from North,
    clockwise (vehicleOrientationAngle).
    """
    yaw = math.radians(yaw_deg)
    # x forward -> (sin, cos) in (East, North); y left -> (-cos, sin).
    return x * math.sin(yaw) - y * math.cos(yaw), x * math.cos(yaw) + y * math.sin(yaw)


def east_north_to_vehicle(east: float, north: float, yaw_deg: float) -> tuple:
    """The inverse of :func:`vehicle_to_east_north`."""
    yaw = math.radians(yaw_deg)
    return east * math.sin(yaw) + north * math.cos(yaw), -east * math.cos(yaw) + north * math.sin(yaw)


def to_vehicle_frame(origin: tuple, yaw_deg: float, point: tuple) -> tuple:
    """
    Vehicle coordinates (x forward, y left, m) of a WGS84 position (latitude,
    longitude) relative to a station at ``origin`` oriented ``yaw_deg``, through the
    local tangent plane at the station (ground plane on the ellipsoid, 6.1).
    """
    e, n, _ = local_tangent_plane((origin[0], origin[1], 0.0), (point[0], point[1], 0.0))
    return east_north_to_vehicle(e, n, yaw_deg)


def from_vehicle_frame(origin: tuple, yaw_deg: float, x: float, y: float) -> tuple:
    """The WGS84 position (latitude, longitude) at vehicle coordinates (x, y) of a station
    at ``origin`` oriented ``yaw_deg``."""
    e, n = vehicle_to_east_north(x, y, yaw_deg)
    return offset_position(origin[0], origin[1], e, n)


@dataclass(frozen=True)
class DeltaPosition:
    """
    A position relative to a reference position (CDD DeltaReferencePosition):
    differences of latitude and longitude (degrees, the longitude wrapped to +-180) and
    of height (m, None when either height is unknown).
    """

    delta_latitude_deg: float
    delta_longitude_deg: float
    delta_altitude_m: Optional[float] = None

    @classmethod
    def between(cls, reference: tuple, point: tuple) -> "DeltaPosition":
        """``point`` relative to ``reference`` (latitude, longitude, height or None)."""
        altitude = (None if point[2] is None or reference[2] is None
                    else point[2] - reference[2])
        return cls(point[0] - reference[0], _wrap_longitude_deg(point[1] - reference[1]),
                   altitude)

    def to_cdd(self) -> tuple:
        """CDD encoding: (DeltaLatitude, DeltaLongitude, DeltaAltitude)."""
        return (units.delta_latitude_longitude(self.delta_latitude_deg),
                units.delta_latitude_longitude(self.delta_longitude_deg),
                units.delta_altitude(self.delta_altitude_m))
