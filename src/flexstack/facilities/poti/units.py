"""
SI <-> CDD (ETSI TS 102 894-2) encodings of the PoTi quantities, the one place where
PoTi values become message integers.

The rules follow the CDD definitions: values and confidences of the form "n if the
value is <= n x unit and > (n - 1) x unit" round **up** (e.g. a 3,211 m semi-axis is
322 cm); latitude, longitude and angles round to the nearest unit; every type has its
"unavailable" (and where defined "out of range") code. ``None`` stands for
"unavailable" in both directions.

Mirrors ``rustflexstack::facilities::poti::units``.
"""

from __future__ import annotations

import math
from typing import Optional

#: Tolerance against binary floating point (e.g. 0.07 / 0.01 = 7.000000000000001).
_EPS = 1e-9


def _ceil_units(value: float, unit: float) -> int:
    return math.ceil(value / unit - _EPS)


def _round_half_away(value: float) -> int:
    """Round half away from zero (as Rust ``f64::round``)."""
    return int(math.floor(abs(value) + 0.5)) * (1 if value >= 0 else -1)


# ── Latitude / Longitude (0,1 µdeg) ──────────────────────────────────────────────

LATITUDE_UNAVAILABLE = 900_000_001
LONGITUDE_UNAVAILABLE = 1_800_000_001


def latitude(deg: Optional[float]) -> int:
    """Latitude (CDD, 10^-7 degree)."""
    if deg is None:
        return LATITUDE_UNAVAILABLE
    return max(-900_000_000, min(900_000_000, _round_half_away(deg * 1e7)))


def longitude(deg: Optional[float]) -> int:
    """Longitude (CDD, 10^-7 degree), normalised to (-180, 180]; -1 800 000 000 is not used."""
    if deg is None:
        return LONGITUDE_UNAVAILABLE
    v = (_round_half_away(deg * 1e7) + 1_800_000_000) % 3_600_000_000 - 1_800_000_000
    return 1_800_000_000 if v == -1_800_000_000 else v


def latitude_deg(value: int) -> Optional[float]:
    """Latitude (degrees) of a CDD Latitude; None when unavailable."""
    return None if value == LATITUDE_UNAVAILABLE else value / 1e7


def longitude_deg(value: int) -> Optional[float]:
    """Longitude (degrees) of a CDD Longitude; None when unavailable."""
    return None if value == LONGITUDE_UNAVAILABLE else value / 1e7


# ── Altitude (0,01 m) and AltitudeConfidence ────────────────────────────────────

ALTITUDE_UNAVAILABLE = 800_001


def altitude(m: Optional[float]) -> int:
    """AltitudeValue (CDD, 0,01 m): -100 000 at or below -1 000 m, 800 000 above 7 999,99 m."""
    if m is None:
        return ALTITUDE_UNAVAILABLE
    if m <= -1000.0:
        return -100_000
    if m > 7999.99:
        return 800_000
    return max(-99_999, min(799_999, _ceil_units(m, 0.01)))


def altitude_m(value: int) -> Optional[float]:
    """Altitude (m) of a CDD AltitudeValue; None when unavailable."""
    return None if value == ALTITUDE_UNAVAILABLE else value / 100.0


#: Upper bounds (m) of AltitudeConfidence 0 (alt-000-01) to 13 (alt-200-00).
_ALTITUDE_CONFIDENCE_BOUNDS = (0.01, 0.02, 0.05, 0.1, 0.2, 0.5, 1.0, 2.0, 5.0, 10.0,
                               20.0, 50.0, 100.0, 200.0)
ALTITUDE_CONFIDENCE_OUT_OF_RANGE = 14
ALTITUDE_CONFIDENCE_UNAVAILABLE = 15


def altitude_confidence(m: Optional[float]) -> int:
    """AltitudeConfidence (CDD enumeration) of a 95 % confidence value in metres."""
    if m is None:
        return ALTITUDE_CONFIDENCE_UNAVAILABLE
    for i, bound in enumerate(_ALTITUDE_CONFIDENCE_BOUNDS):
        if m <= bound + _EPS:
            return i
    return ALTITUDE_CONFIDENCE_OUT_OF_RANGE


def altitude_confidence_m(value: int) -> Optional[float]:
    """Upper bound (m) of an AltitudeConfidence; None for out of range / unavailable."""
    return _ALTITUDE_CONFIDENCE_BOUNDS[value] if 0 <= value < len(_ALTITUDE_CONFIDENCE_BOUNDS) else None


# ── Position confidence ellipse ─────────────────────────────────────────────────

SEMI_AXIS_LENGTH_OUT_OF_RANGE = 4094
SEMI_AXIS_LENGTH_UNAVAILABLE = 4095


def semi_axis_length(m: Optional[float]) -> int:
    """SemiAxisLength (CDD, 0,01 m; 0 is not used; 4094 above 40,93 m)."""
    if m is None:
        return SEMI_AXIS_LENGTH_UNAVAILABLE
    if m > 40.93 + _EPS:
        return SEMI_AXIS_LENGTH_OUT_OF_RANGE
    return max(1, _ceil_units(m, 0.01))


def semi_axis_length_m(value: int) -> Optional[float]:
    """Upper bound (m) of a SemiAxisLength; None for out of range / unavailable."""
    return value / 100.0 if 1 <= value < SEMI_AXIS_LENGTH_OUT_OF_RANGE else None


# ── Angles: Wgs84AngleValue / HeadingValue (0,1°) ───────────────────────────────

ANGLE_UNAVAILABLE = 3601


def wgs84_angle(deg: Optional[float]) -> int:
    """
    Wgs84AngleValue / HeadingValue (CDD, 0,1 degree from WGS84 North, clockwise; 3600
    is not used: 359,95 degrees and above become 0).
    """
    if deg is None:
        return ANGLE_UNAVAILABLE
    return _round_half_away((deg % 360.0) * 10.0) % 3600


def heading_value(deg: Optional[float]) -> int:
    """HeadingValue (same encoding as :func:`wgs84_angle`)."""
    return wgs84_angle(deg)


def angle_deg(value: int) -> Optional[float]:
    """Angle (degrees) of a Wgs84AngleValue / HeadingValue; None when unavailable."""
    return value / 10.0 if 0 <= value < 3600 else None


# ── IEEE 1609.2 Elevation (generationLocation) ─────────────────────────────────

#: The "unknown" Elevation of IEEE 1609.2-2012. Not sent any more: under IEEE 1609.2-2016
#: (TS 103 097 V2) it reads as +5 734,5 m.
ELEVATION_LEGACY_UNKNOWN = 0xF000

#: Elevation sent when no altitude has ever been known: 0 m above the WGS84 ellipsoid.
#: IEEE 1609.2-2016 has no "unknown" Elevation, so every value claims a height; this one
#: is in range and no further from the truth than any other.
ELEVATION_NO_ALTITUDE = 4095


def elevation_1609(height_m: Optional[float]) -> int:
    """
    IEEE 1609.2-2016 Elevation (Uint16) of an altitude in metres: decimetres above
    -409,5 m, i.e. -409,5 m ... 6 143,9 m -> 0 ... 65 534 (rounded to the nearest
    decimetre); :data:`ELEVATION_NO_ALTITUDE` without altitude (the GN router keeps the last known
    one, so this is only before any).
    """
    if height_m is None:
        return ELEVATION_NO_ALTITUDE
    return max(0, min(65_534, _round_half_away((height_m + 409.5) * 10.0)))


# ── Speed (0,01 m/s) and confidences ────────────────────────────────────────────

SPEED_VALUE_UNAVAILABLE = 16_383
CONFIDENCE_OUT_OF_RANGE = 126
CONFIDENCE_UNAVAILABLE = 127


def speed_value(mps: Optional[float]) -> int:
    """SpeedValue (CDD, 0,01 m/s; 0 in standstill, 16 382 above 163,81 m/s)."""
    if mps is None:
        return SPEED_VALUE_UNAVAILABLE
    if mps <= 0.0:
        return 0
    if mps > 163.81 + _EPS:
        return 16_382
    return max(1, min(16_381, _ceil_units(mps, 0.01)))


def speed_mps(value: int) -> Optional[float]:
    """Speed (m/s) of a CDD SpeedValue; None when unavailable."""
    return None if value == SPEED_VALUE_UNAVAILABLE else value / 100.0


def _confidence_1_to_125(value: Optional[float], unit: float) -> int:
    if value is None:
        return CONFIDENCE_UNAVAILABLE
    if value > 125 * unit + _EPS:
        return CONFIDENCE_OUT_OF_RANGE
    return max(1, _ceil_units(value, unit))


def speed_confidence(mps: Optional[float]) -> int:
    """SpeedConfidence (CDD, 0,01 m/s at 95 %; 126 above 1,25 m/s)."""
    return _confidence_1_to_125(mps, 0.01)


def heading_confidence(deg: Optional[float]) -> int:
    """HeadingConfidence / Wgs84AngleConfidence (CDD, 0,1 degree at 95 %; 126 above 12,5)."""
    return _confidence_1_to_125(deg, 0.1)


def confidence_value(value: int, unit: float) -> Optional[float]:
    """
    Upper bound of a SpeedConfidence (m/s) or HeadingConfidence (degrees); None for out
    of range / unavailable.
    """
    return value * unit if 1 <= value < CONFIDENCE_OUT_OF_RANGE else None


# ── Release 2 quantities (EN 302 890-2 6.1, 6.3.2.5) ───────────────────────────

YAW_RATE_UNAVAILABLE = 32_767


def yaw_rate_value(dps: Optional[float]) -> int:
    """YawRateValue (CDD, 0,01 deg/s, positive anticlockwise i.e. to the left; +-32 766
    beyond +-327,65 deg/s)."""
    if dps is None:
        return YAW_RATE_UNAVAILABLE
    return max(-32_766, min(32_766, _ceil_units(dps, 0.01)))


def yaw_rate_dps(value: int) -> Optional[float]:
    """Yaw rate (deg/s) of a CDD YawRateValue; None when unavailable."""
    return None if value == YAW_RATE_UNAVAILABLE else value / 100.0


#: Upper bounds (deg/s) of YawRateConfidence 0 (degSec-000-01) to 6 (degSec-100-00).
_YAW_RATE_CONFIDENCE_BOUNDS = (0.01, 0.05, 0.1, 1.0, 5.0, 10.0, 100.0)
YAW_RATE_CONFIDENCE_OUT_OF_RANGE = 7
YAW_RATE_CONFIDENCE_UNAVAILABLE = 8


def yaw_rate_confidence(dps: Optional[float]) -> int:
    """YawRateConfidence (CDD enumeration) of a 95 % confidence value in deg/s."""
    return _bounded_enum(dps, _YAW_RATE_CONFIDENCE_BOUNDS, YAW_RATE_CONFIDENCE_OUT_OF_RANGE,
                         YAW_RATE_CONFIDENCE_UNAVAILABLE)


ACCELERATION_UNAVAILABLE = 161


def acceleration_value(mps2: Optional[float]) -> int:
    """AccelerationValue (CDD, 0,1 m/s2; -160 at or below -16 m/s2, 160 above 15,9 m/s2)."""
    if mps2 is None:
        return ACCELERATION_UNAVAILABLE
    if mps2 <= -16.0:
        return -160
    if mps2 > 15.9 + _EPS:
        return 160
    return max(-159, min(159, _ceil_units(mps2, 0.1)))


def acceleration_mps2(value: int) -> Optional[float]:
    """Acceleration (m/s2) of a CDD AccelerationValue; None when unavailable."""
    return None if value == ACCELERATION_UNAVAILABLE else value / 10.0


ACCELERATION_CONFIDENCE_OUT_OF_RANGE = 101
ACCELERATION_CONFIDENCE_UNAVAILABLE = 102


def acceleration_confidence(mps2: Optional[float]) -> int:
    """AccelerationConfidence (CDD, 0,1 m/s2 at 95 %; 0 is not used; 101 above 10 m/s2)."""
    if mps2 is None:
        return ACCELERATION_CONFIDENCE_UNAVAILABLE
    if mps2 > 10.0 + _EPS:
        return ACCELERATION_CONFIDENCE_OUT_OF_RANGE
    return max(1, _ceil_units(mps2, 0.1))


CURVATURE_UNAVAILABLE = 1023


def curvature_value(per_m: Optional[float]) -> int:
    """CurvatureValue (CDD, 1 / radius x 10 000, positive to the left; -1023 below -1023,
    1022 above 1021)."""
    if per_m is None:
        return CURVATURE_UNAVAILABLE
    v = per_m * 10_000.0
    if v < -1023.0:
        return -1023
    if v > 1021.0 + _EPS:
        return 1022
    return max(-1022, min(1021, _ceil_units(v, 1.0)))


def curvature_per_m(value: int) -> Optional[float]:
    """Curvature (1/m) of a CDD CurvatureValue; None when unavailable."""
    return None if value == CURVATURE_UNAVAILABLE else value / 10_000.0


#: Upper bounds (1/m) of CurvatureConfidence 0 (onePerMeter-0-00002) to 5 (onePerMeter-0-1).
_CURVATURE_CONFIDENCE_BOUNDS = (0.000_02, 0.000_1, 0.000_5, 0.002, 0.01, 0.1)
CURVATURE_CONFIDENCE_OUT_OF_RANGE = 6
CURVATURE_CONFIDENCE_UNAVAILABLE = 7


def curvature_confidence(per_m: Optional[float]) -> int:
    """CurvatureConfidence (CDD enumeration) of a 95 % confidence value in 1/m."""
    return _bounded_enum(per_m, _CURVATURE_CONFIDENCE_BOUNDS, CURVATURE_CONFIDENCE_OUT_OF_RANGE,
                         CURVATURE_CONFIDENCE_UNAVAILABLE)


def curvature_calculation_mode(from_yaw_rate: Optional[bool]) -> int:
    """CurvatureCalculationMode (CDD): 0 yawRateUsed, 1 yawRateNotUsed, 2 unavailable."""
    if from_yaw_rate is None:
        return 2
    return 0 if from_yaw_rate else 1


def drive_direction(backward: Optional[bool]) -> int:
    """DriveDirection (CDD): 0 forward, 1 backward, 2 unavailable."""
    if backward is None:
        return 2
    return 1 if backward else 0


def _bounded_enum(value: Optional[float], bounds: tuple, out_of_range: int,
                  unavailable: int) -> int:
    """The index of the first bound >= ``value`` (CDD confidence enumerations)."""
    if value is None:
        return unavailable
    for i, bound in enumerate(bounds):
        if value <= bound + _EPS:
            return i
    return out_of_range


def cartesian_angle(deg: Optional[float]) -> int:
    """
    CartesianAngleValue (CDD, 0,1 degree, counted positive in a right-hand local frame,
    0 ... 3599: "<= n x 0,1 and > (n - 1) x 0,1", rounding up; negative angles wrap, e.g.
    a roll of -2 degrees is 3580; 3601 unavailable). Its confidence is an
    AngleConfidence, encoded as :func:`heading_confidence`.
    """
    if deg is None:
        return ANGLE_UNAVAILABLE
    return _ceil_units(deg % 360.0, 0.1) % 3600


# ── Relative positions (DeltaReferencePosition, e.g. DENM traces) ──────────────

DELTA_LATITUDE_LONGITUDE_UNAVAILABLE = 131_072
DELTA_ALTITUDE_UNAVAILABLE = 12_800


def delta_latitude_longitude(deg: Optional[float]) -> int:
    """
    DeltaLatitude / DeltaLongitude (CDD, 1e-7 degree, nearest unit); offsets beyond
    +-131 071 units (about +-1,46 km of latitude) are not representable and give
    "unavailable".
    """
    if deg is None:
        return DELTA_LATITUDE_LONGITUDE_UNAVAILABLE
    v = _round_half_away(deg * 1e7)
    return v if abs(v) <= 131_071 else DELTA_LATITUDE_LONGITUDE_UNAVAILABLE


def path_delta_time(seconds: float) -> Optional[int]:
    """
    PathDeltaTime (CDD, 0,01 s, 1 ... 65 535; rounded up, 0 becomes 1): the travel time
    between two path points; None beyond 655,35 s.
    """
    n = max(1, _ceil_units(max(0.0, seconds), 0.01))
    return n if n <= 65_535 else None


def delta_altitude(m: Optional[float]) -> int:
    """DeltaAltitude (CDD, 0,01 m; -12 700 at or below -127 m, 12 799 at or above 127,99 m)."""
    if m is None:
        return DELTA_ALTITUDE_UNAVAILABLE
    if m <= -127.0:
        return -12_700
    if m >= 127.99 - _EPS:
        return 12_799
    return max(-12_699, min(12_798, _ceil_units(m, 0.01)))
