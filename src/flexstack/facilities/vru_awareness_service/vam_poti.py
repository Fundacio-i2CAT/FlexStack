"""
VAM content from the PoTi entity (ETSI EN 302 890-2 V2.1.1 clause 5.5.5, Table 4;
ETSI TS 103 300-3).

:func:`apply_poti_state` writes the reference position (for a pedestrian, the face side
of the bounding box, EN 302 890-2 6.2.6), altitude, heading, speed, their 95 %
confidences and the generation time of a PoTi state into a VAM, through the CDD
encodings of :mod:`flexstack.facilities.poti.units`, and the release 2 quantities the
state has (EN 302 890-2 6.1, 6.3.2.5): longitudinal, lateral and vertical acceleration,
curvature and its calculation mode, yaw rate, orientation (the attitude's
vehicleOrientationAngle) and roll angle, with their 95 % confidences; those the state
lacks keep the VAM's values.

Mirrors ``rustflexstack::facilities::vru_awareness_service::vam_poti``.
"""

from __future__ import annotations

from ..ca_basic_service.cam_poti import (ALTITUDE_CONFIDENCE_NAMES, CURVATURE_CONFIDENCE_NAMES,
                                         YAW_RATE_CONFIDENCE_NAMES)
from ..poti import units
from ..poti.state import KinematicState, Motion


def apply_poti_state(vam: dict, state: KinematicState) -> None:
    """
    Write the PoTi state into the basic container (reference position, its confidence
    ellipse, altitude and its confidence), the VRU high-frequency container (heading,
    speed and their confidences) and generationDeltaTime of a VAM (as dict).
    """
    c = state.confidence
    vam["vam"]["generationDeltaTime"] = state.timestamp.generation_delta_time()
    params = vam["vam"]["vamParameters"]
    reference = params["basicContainer"]["referencePosition"]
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
    hf = params["vruHighFrequencyContainer"]
    hf["heading"] = {"value": units.wgs84_angle(state.heading_deg),
                     "confidence": units.heading_confidence(c.heading_deg)}
    hf["speed"] = {"speedValue": units.speed_value(state.horizontal_speed_mps),
                   "speedConfidence": units.speed_confidence(c.speed_mps)}
    _apply_motion(hf, state.motion)


def _apply_motion(hf: dict, motion: Motion) -> None:
    """The release 2 quantities of the state into the VRU high-frequency container
    (only those the state has)."""
    d, mc = motion.dynamics, motion.confidence
    for key, value, conf in (
            ("longitudinalAcceleration", d.longitudinal_acceleration_mps2,
             mc.longitudinal_acceleration_mps2),
            ("lateralAcceleration", d.lateral_acceleration_mps2, mc.lateral_acceleration_mps2),
            ("verticalAcceleration", d.vertical_acceleration_mps2, mc.vertical_acceleration_mps2)):
        if value is not None:
            hf[key] = {f"{key}Value": units.acceleration_value(value),
                       f"{key}Confidence": units.acceleration_confidence(conf)}
    if motion.curvature is not None:
        hf["curvature"] = {
            "curvatureValue": units.curvature_value(motion.curvature.per_m),
            "curvatureConfidence":
                CURVATURE_CONFIDENCE_NAMES[units.curvature_confidence(mc.curvature_per_m)],
        }
        hf["curvatureCalculationMode"] = ("yawRateUsed" if motion.curvature.from_yaw_rate
                                          else "yawRateNotUsed")
    if d.yaw_rate_dps is not None:
        hf["yawRate"] = {
            "yawRateValue": units.yaw_rate_value(d.yaw_rate_dps),
            "yawRateConfidence": YAW_RATE_CONFIDENCE_NAMES[units.yaw_rate_confidence(mc.yaw_rate_dps)],
        }
    if motion.attitude is not None:
        hf["orientation"] = {"value": units.wgs84_angle(motion.attitude.yaw_deg),
                             "confidence": units.heading_confidence(mc.yaw_deg)}
        if motion.attitude.roll_deg is not None:
            hf["rollAngle"] = {"value": units.cartesian_angle(motion.attitude.roll_deg),
                               "confidence": units.heading_confidence(mc.roll_deg)}
