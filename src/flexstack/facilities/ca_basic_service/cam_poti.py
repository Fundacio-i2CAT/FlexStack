"""
CAM content from the PoTi entity (ETSI EN 302 890-2 V2.1.1 clause 5.5.5, Table 4;
ETSI EN 302 637-2).

:func:`apply_poti_state` writes the position, altitude, heading, speed, their 95 %
confidences (EN 302 890-2 6.3.2) and the generation time of a PoTi state into a CAM,
and the release 2 quantities the state has (drive direction, curvature and its
calculation mode, yaw rate, longitudinal, lateral and vertical accelerations with their
95 % confidences, 6.1 and 6.3.2.5); those the state lacks keep the CAM's values (e.g.
the in-vehicle data, applied before), through the CDD encodings of :mod:`flexstack.facilities.poti.units`.
``generationDeltaTime`` is the time of the reference position (EN 302 637-2), i.e. the
instant of the state, so position and time of the CAM refer to the same moment (EN
302 890-2 6.1).

:func:`tpv_of` gives the TPV view of a state, for the generation conditions, path
history and low-frequency container of the transmission management, which still work
on TPV data.

Mirrors ``rustflexstack::facilities::ca_basic_service::cam_poti``.
"""

from __future__ import annotations

from datetime import datetime, timezone

from ..poti import units
from ..poti.state import DriveDirection, KinematicState, Motion

#: CurvatureConfidence names of the CDD codes 0 ... 7.
CURVATURE_CONFIDENCE_NAMES = (
    "onePerMeter-0-00002", "onePerMeter-0-0001", "onePerMeter-0-0005", "onePerMeter-0-002",
    "onePerMeter-0-01", "onePerMeter-0-1", "outOfRange", "unavailable",
)
#: YawRateConfidence names of the CDD codes 0 ... 8.
YAW_RATE_CONFIDENCE_NAMES = (
    "degSec-000-01", "degSec-000-05", "degSec-000-10", "degSec-001-00", "degSec-005-00",
    "degSec-010-00", "degSec-100-00", "outOfRange", "unavailable",
)

#: AltitudeConfidence names of the CDD codes 0 ... 15.
ALTITUDE_CONFIDENCE_NAMES = (
    "alt-000-01", "alt-000-02", "alt-000-05", "alt-000-10", "alt-000-20", "alt-000-50",
    "alt-001-00", "alt-002-00", "alt-005-00", "alt-010-00", "alt-020-00", "alt-050-00",
    "alt-100-00", "alt-200-00", "outOfRange", "unavailable",
)


def apply_poti_state(cam: dict, state: KinematicState) -> None:
    """
    Write the PoTi state into the basic container (reference position, its confidence
    ellipse, altitude and its confidence), the high-frequency container (heading, speed
    and their confidences) and generationDeltaTime of a CAM (as dict).
    """
    c = state.confidence
    cam["cam"]["generationDeltaTime"] = state.timestamp.generation_delta_time()
    reference = cam["cam"]["camParameters"]["basicContainer"]["referencePosition"]
    reference["latitude"] = units.latitude(state.latitude_deg)
    reference["longitude"] = units.longitude(state.longitude_deg)
    if c.horizontal is not None:
        major, minor, orientation = c.horizontal.to_cdd()
    else:
        major = minor = units.SEMI_AXIS_LENGTH_UNAVAILABLE
        orientation = units.ANGLE_UNAVAILABLE
    reference["positionConfidenceEllipse"] = {
        "semiMajorAxisLength": major,
        "semiMinorAxisLength": minor,
        "semiMajorAxisOrientation": orientation,
    }
    reference["altitude"] = {
        "altitudeValue": units.altitude(state.altitude_m),
        "altitudeConfidence": ALTITUDE_CONFIDENCE_NAMES[units.altitude_confidence(c.vertical_m)],
    }
    hf_choice, hf = cam["cam"]["camParameters"]["highFrequencyContainer"]
    if hf_choice == "basicVehicleContainerHighFrequency":
        hf["heading"] = {"headingValue": units.heading_value(state.heading_deg),
                         "headingConfidence": units.heading_confidence(c.heading_deg)}
        hf["speed"] = {"speedValue": units.speed_value(state.horizontal_speed_mps),
                       "speedConfidence": units.speed_confidence(c.speed_mps)}
        _apply_motion(hf, state.motion)


def _apply_motion(hf: dict, motion: Motion) -> None:
    """The release 2 quantities of the state into the high-frequency container (only
    those the state has)."""
    c = motion.confidence
    d = motion.dynamics
    if motion.drive_direction is not None:
        hf["driveDirection"] = ("backward" if motion.drive_direction is DriveDirection.BACKWARD
                                else "forward")
    if motion.curvature is not None:
        hf["curvature"] = {
            "curvatureValue": units.curvature_value(motion.curvature.per_m),
            "curvatureConfidence":
                CURVATURE_CONFIDENCE_NAMES[units.curvature_confidence(c.curvature_per_m)],
        }
        hf["curvatureCalculationMode"] = ("yawRateUsed" if motion.curvature.from_yaw_rate
                                          else "yawRateNotUsed")
    if d.yaw_rate_dps is not None:
        hf["yawRate"] = {
            "yawRateValue": units.yaw_rate_value(d.yaw_rate_dps),
            "yawRateConfidence": YAW_RATE_CONFIDENCE_NAMES[units.yaw_rate_confidence(c.yaw_rate_dps)],
        }
    for key, value, conf in (
            ("longitudinalAcceleration", d.longitudinal_acceleration_mps2,
             c.longitudinal_acceleration_mps2),
            ("lateralAcceleration", d.lateral_acceleration_mps2, c.lateral_acceleration_mps2),
            ("verticalAcceleration", d.vertical_acceleration_mps2, c.vertical_acceleration_mps2)):
        if value is not None:
            hf[key] = {"value": units.acceleration_value(value),
                       "confidence": units.acceleration_confidence(conf)}


def tpv_of(state: KinematicState) -> dict:
    """
    The TPV view of a PoTi state (reference point 0), for the generation conditions,
    path history and low-frequency container.
    """
    unix_us = state.timestamp.to_unix_utc_micros()
    time = datetime.fromtimestamp(unix_us // 1_000_000, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    tpv = {
        "class": "TPV",
        "mode": 3,
        "time": f"{time}.{(unix_us % 1_000_000) // 1000:03d}Z",
        "lat": state.latitude_deg,
        "lon": state.longitude_deg,
        "speed": state.horizontal_speed_mps if state.horizontal_speed_mps is not None else 0.0,
        "track": state.heading_deg if state.heading_deg is not None else 0.0,
    }
    if state.altitude_m is not None:
        tpv["altHAE"] = state.altitude_m
    return tpv
