"""
The PoTi entity of one ITS-S (ETSI EN 302 890-2 V2.1.1 clauses 5.4, 5.5, 6).

:meth:`Poti.update` turns a source measurement into the kinematic state of reference
point 0:

1. uncertainties of the source -> 95 % confidences (:class:`ConfidenceLevel`);
2. adding the station clock error x speed (6.3.4: the clock accuracy is taken into
   account; an unknown accuracy counts as pPoTiMaxTimeDiff);
3. adding the lever arm x orientation confidence of the antenna -> reference shift
   (the orientation is the attitude's yaw, else the heading reversed when driving
   backwards: 6.1, orientation differs from heading);
4. antenna -> reference point 0 (:meth:`StationGeometry.antenna_to_reference`);
5. release 2 quantities (attitude, accelerations, rotational velocities) at 95 %, and
   the curvature: from the source, else yaw rate / speed, else the heading change
   between fixes (6.1, 6.3.2.5).

Release 2 functions: dead reckoning with motion sensors (:meth:`Poti.update_motion`,
reliable while the confidence stays within ``max_dead_reckoning_confidence_m``),
validation after
reactivation (:meth:`Poti.reactivate`) and configuration through the
management entity (:meth:`Poti.configure`, MF-SAP).

Inflations are added to both ellipse axes: a conservative bound, which clause 6.3.1
allows ("any more conservative confidence would also be a valid confidence").

The state is handed out by :meth:`Poti.latest` / :meth:`Poti.state_at` (on request)
and to subscribers on every update (on trigger), 5.5.1. Its reliability is evaluated
at that moment (:class:`Unreliability`).

Mirrors ``rustflexstack::facilities::poti::entity``.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field, replace
from datetime import timedelta
from typing import Callable, List, Optional, Tuple

from .geodesy import distance_m, offset_position
from .geometry import StationGeometry
from .source import AxesUncertainty, MotionMeasurement, PositionMeasurement
from .state import (Curvature, DriveDirection, KinematicState, PosConfidenceEllipse,
                    StateConfidence, Unreliability, UnreliabilityKind, orientation_deg)
from .time import ItsTimestamp, MaxTimeDiff, P_POTI_MAX_TIME_DIFF, StationClock

#: Below this speed the curvature is not derived (m/s): 1 / radius from a yaw rate or
#: a heading change is ill-conditioned when standing.
CURVATURE_MIN_SPEED_MPS = 1.0
#: Shortest path between two fixes from which a curvature is derived (m).
CURVATURE_MIN_DISTANCE_M = 1.0
#: Longest gap between two fixes from which a curvature is derived.
CURVATURE_MAX_GAP = timedelta(seconds=1)
#: Default of :attr:`PotiConfig.max_dead_reckoning_confidence_m`: the largest CDD
#: SemiAxisLength (40,93 m).
MAX_DEAD_RECKONING_CONFIDENCE_M = 40.93


@dataclass(frozen=True)
class PotiConfig:
    """Configuration of a PoTi entity (MF-SAP, 5.5.3: implementation specific)."""

    #: A state older than this is unreliable.
    max_age: timedelta = timedelta(seconds=1)
    #: pPoTiMaxTimeDiff the station is held to (6.3.4).
    max_time_diff: MaxTimeDiff = field(default_factory=MaxTimeDiff)
    #: A state whose horizontal semi-major confidence exceeds this is unreliable (m);
    #: None: no limit.
    max_horizontal_confidence_m: Optional[float] = None
    #: A dead-reckoned state is reliable while its horizontal 95 % confidence
    #: (larger semi-axis) is at most this (m). Default: 40,93 m, the largest confidence a
    #: CAM / DENM SemiAxisLength can carry; beyond it the messages can only say "out of
    #: range".
    max_dead_reckoning_confidence_m: float = MAX_DEAD_RECKONING_CONFIDENCE_M
    #: Optional time limit after the last position fix for a dead-reckoned state to stay
    #: reliable; None: bounded by the confidence only.
    max_dead_reckoning: Optional[timedelta] = None
    #: Consecutive consistent fixes needed to validate the state after a reactivation
    #: (5.4.2 NOTE 2).
    reactivation_fixes: int = 2

    def evolve(self, **changes) -> "PotiConfig":
        """A copy with ``changes``."""
        return replace(self, **changes)


def _ms(d: timedelta) -> int:
    return d // timedelta(milliseconds=1)


class Poti:  # pylint: disable=too-many-instance-attributes
    """The Position and Time management entity of an ITS-S."""

    def __init__(self, geometry: StationGeometry, clock: StationClock,
                 config: Optional[PotiConfig] = None) -> None:
        geometry.validate()
        self.geometry = geometry
        self.clock = clock
        self.config = config if config is not None else PotiConfig()
        self._state: Optional[KinematicState] = None
        #: The state of the last position fix (curvature from heading changes).
        self._last_fix: Optional[KinematicState] = None
        self._no_fix = False
        #: Last known orientation, for the reference shift at standstill.
        self._last_orientation_deg: Optional[float] = None
        #: After a reactivation: consistent fixes seen so far.
        self._validation: Optional[int] = None
        self._callbacks: List[Callable[[KinematicState], None]] = []

    def configure(self, config: PotiConfig) -> None:
        """
        Reconfigure the entity through the management entity (MF-SAP, 5.5.3;
        implementation specific). Applies from the next state handed out.
        """
        self.config = config

    def add_callback(self, callback: Callable[[KinematicState], None]) -> None:
        """Receive every new state (5.5.1, provision on trigger)."""
        self._callbacks.append(callback)

    def remove_callback(self, callback: Callable[[KinematicState], None]) -> None:
        """Stop passing states to ``callback``."""
        self._callbacks.remove(callback)

    def report_no_fix(self) -> None:
        """
        The source reports no fix: the last state is unreliable (NO_FIX) until the next
        fix or the next dead-reckoned state from the motion sensors
        (:meth:`update_motion`). PoTi does not extrapolate without sensors: a
        receiver can do that from the last state it got, with its timestamp and
        confidences.
        """
        self._no_fix = True

    def reactivate(self) -> None:
        """
        The system the ITS-S is part of is reactivated (5.4.2 NOTE 2; PoTi may
        have kept running meanwhile): the state is provided as NOT_VALIDATED until
        ``reactivation_fixes`` consecutive fresh fixes, each meeting the clock and
        confidence requirements and consistent with the prediction from the previous
        one, have validated it.
        """
        self._validation = 0

    def update(self, m: PositionMeasurement) -> KinematicState:
        """Process a position measurement; returns the new state (also passed to the callbacks)."""
        self._no_fix = False
        timestamp = m.time if m.time is not None else self.clock.now()
        orientation = orientation_deg(m.motion, m.heading_deg)
        if orientation is not None:
            self._last_orientation_deg = orientation
        confidence = self._confidence_of(m)
        shift = orientation if orientation is not None else self._last_orientation_deg
        if shift is not None:
            lat, lon, alt = self.geometry.antenna_to_reference(
                m.latitude_deg, m.longitude_deg, m.altitude_hae_m, shift)
        else:
            # Unknown orientation: the antenna position, with the lever arm in the
            # confidence (_confidence_of).
            lat, lon = m.latitude_deg, m.longitude_deg
            alt = None if m.altitude_hae_m is None else m.altitude_hae_m - self.geometry.antenna[2]
        state = KinematicState(
            timestamp=timestamp,
            measured_at=timestamp,
            station_type=self.geometry.station_type,
            latitude_deg=lat,
            longitude_deg=lon,
            altitude_m=alt,
            horizontal_speed_mps=m.speed_mps,
            vertical_speed_mps=m.vertical_speed_mps,
            heading_deg=m.heading_deg,
            confidence=confidence,
            motion=m.motion.evolve(confidence=m.motion.confidence.to_95(m.level)),
            ref_points=self.geometry.ref_points(),
        )
        if state.motion.curvature is None:
            derived = _curvature_from_yaw_rate(state)
            if derived is None and self._last_fix is not None:
                derived = _curvature_from_headings(self._last_fix, state)
            if derived is not None:
                curvature, conf = derived
                state = state.evolve(motion=state.motion.evolve(
                    curvature=curvature,
                    confidence=state.motion.confidence.evolve(curvature_per_m=conf)))
        self._validate(state)
        self._last_fix = state
        return self._publish(state)

    def update_motion(self, m: MotionMeasurement) -> Optional[KinematicState]:
        """
        Dead reckoning with the motion sensors (6.1): the state is advanced from
        the last one to the measurement's time with its speed and yaw rate (constant
        turn rate), its confidences grown accordingly, and handed out like a fix,
        timestamped with the sensors' acquisition time. It stays reliable while its
        confidence is within ``max_dead_reckoning_confidence_m`` (and
        ``max_dead_reckoning``, if set). None before the first fix.
        """
        s = self._state
        if s is None:
            return None
        t = m.time if m.time is not None else self.clock.now()
        since = s.dead_reckoned_since if s.dead_reckoned_since is not None else s.measured_at
        confidence = s.confidence
        speed = s.horizontal_speed_mps
        if m.speed_mps is not None:
            speed = m.speed_mps
            confidence = replace(confidence, speed_mps=None if m.speed_uncertainty_mps is None
                                 else m.level.interval_95(m.speed_uncertainty_mps))
        if m.motion.dynamics.yaw_rate_dps is None:
            # Without a yaw rate the heading is not tracked: its error is unbounded.
            confidence = replace(confidence, heading_deg=None)
        sensed_conf = m.motion.confidence.to_95(m.level)
        motion_conf = s.motion.confidence
        motion = s.motion
        if m.motion.drive_direction is not None:
            motion = motion.evolve(drive_direction=m.motion.drive_direction)
        if m.motion.attitude is not None:
            motion = motion.evolve(attitude=m.motion.attitude)
            motion_conf = motion_conf.evolve(yaw_deg=sensed_conf.yaw_deg,
                                             pitch_deg=sensed_conf.pitch_deg,
                                             roll_deg=sensed_conf.roll_deg)
        motion_conf = motion_conf.evolve(
            longitudinal_acceleration_mps2=sensed_conf.longitudinal_acceleration_mps2,
            lateral_acceleration_mps2=sensed_conf.lateral_acceleration_mps2,
            vertical_acceleration_mps2=sensed_conf.vertical_acceleration_mps2,
            yaw_rate_dps=sensed_conf.yaw_rate_dps,
            pitch_rate_dps=sensed_conf.pitch_rate_dps,
            roll_rate_dps=sensed_conf.roll_rate_dps)
        s = s.evolve(horizontal_speed_mps=speed, confidence=confidence,
                     motion=motion.evolve(dynamics=m.motion.dynamics, confidence=motion_conf))
        derived = _curvature_from_yaw_rate(s)
        curvature, conf = derived if derived is not None else (None, None)
        s = s.evolve(motion=s.motion.evolve(
            curvature=curvature, confidence=s.motion.confidence.evolve(curvature_per_m=conf)))
        s = _propagate(s, t).evolve(measured_at=t, dead_reckoned_since=since)
        return self._publish(s)

    def latest(self) -> Optional[KinematicState]:
        """The current state (5.5.1, provision on request), None before the first measurement."""
        return None if self._state is None else self._with_reliability(self._state)

    def state_at(self, t: ItsTimestamp) -> Optional[KinematicState]:
        """
        The state predicted at ``t``: moved along the heading at constant speed,
        turning at the yaw rate when known; the horizontal confidence grown by |dt| x
        (speed confidence + speed x heading confidence in rad), the heading confidence by
        |dt| x yaw rate confidence (speed and 1 rad when a confidence is unknown).
        """
        if self._state is None:
            return None
        return self._with_reliability(_propagate(self._state, t))

    def _publish(self, state: KinematicState) -> KinematicState:
        """Store ``state``, evaluate its reliability and pass it to the callbacks."""
        self._state = state
        out = self._with_reliability(state)
        for callback in list(self._callbacks):
            callback(out)
        return out

    def _validate(self, s: KinematicState) -> None:
        """One step of the post-reactivation validation with fix ``s``."""
        count = self._validation
        if count is None:
            return
        fresh = max(0, self.clock.now().micros_since(s.measured_at)) <= \
            self.config.max_age // timedelta(microseconds=1)
        clock_ok = self.clock.accuracy().meets(self.config.max_time_diff) is not False
        e = s.confidence.horizontal
        limit = self.config.max_horizontal_confidence_m
        confidence_ok = e is not None and (limit is None or max(e.semi_major_m, e.semi_minor_m) <= limit)
        if not (fresh and clock_ok and confidence_ok):
            self._validation = 0
            return
        # Consistent with the prediction from the previous validating fix: the two 95 %
        # regions overlap.
        consistent = count == 0
        if not consistent and self._last_fix is not None:
            predicted = _propagate(self._last_fix, s.timestamp)
            consistent = distance_m(predicted.latitude_deg, predicted.longitude_deg,
                                    s.latitude_deg, s.longitude_deg) \
                <= _radius(predicted) + _radius(s)
        count = count + 1 if consistent else 1
        self._validation = count if count < max(1, self.config.reactivation_fixes) else None

    def _confidence_of(self, m: PositionMeasurement) -> StateConfidence:  # pylint: disable=too-many-locals
        """95 % confidences of the state of measurement ``m`` (6.3.2, 6.3.4)."""
        level = m.level
        error = self.clock.accuracy().error
        clock_error_s = (error if error is not None else P_POTI_MAX_TIME_DIFF).total_seconds()
        heading_conf = (None if m.heading_uncertainty_deg is None
                        else level.interval_95(m.heading_uncertainty_deg))
        # Lever arm of the reference shift: its error is bounded by the arm x the error
        # of the orientation used (the attitude's yaw, otherwise the heading); without
        # orientation, by the arm itself.
        arm = self.geometry.lever_arm_m()
        if m.motion.attitude is not None:
            yaw_unc = m.motion.confidence.yaw_deg
            orientation_conf = None if yaw_unc is None else level.interval_95(yaw_unc)
        else:
            orientation_conf = heading_conf
        known = (orientation_deg(m.motion, m.heading_deg) is not None
                 or self._last_orientation_deg is not None)
        if known:
            lever = 0.0 if orientation_conf is None else arm * min(math.radians(orientation_conf), math.pi)
        else:
            lever = arm
        clock_term = (m.speed_mps or 0.0) * clock_error_s
        horizontal = None
        u = m.horizontal_uncertainty
        if isinstance(u, AxesUncertainty):
            if u.north_m >= u.east_m:
                major, minor, orientation = u.north_m, u.east_m, 0.0
            else:
                major, minor, orientation = u.east_m, u.north_m, 90.0
            horizontal = PosConfidenceEllipse(level.ellipse_95(major), level.ellipse_95(minor),
                                              orientation)
        elif u is not None:
            horizontal = PosConfidenceEllipse(level.ellipse_95(u.semi_major_m),
                                              level.ellipse_95(u.semi_minor_m),
                                              u.orientation_deg % 360.0)
        if horizontal is not None:
            horizontal = horizontal.inflated(clock_term + lever)
        vertical = None
        if m.vertical_uncertainty_m is not None:
            vertical = (level.interval_95(m.vertical_uncertainty_m)
                        + abs(m.vertical_speed_mps or 0.0) * clock_error_s)
        speed = None if m.speed_uncertainty_mps is None else level.interval_95(m.speed_uncertainty_mps)
        return StateConfidence(horizontal, vertical, speed, heading_conf)

    def _with_reliability(self, s: KinematicState) -> KinematicState:
        """``s`` with its reliability at the station clock's current time."""
        now = self.clock.now()
        age_ms = max(0, now.micros_since(s.measured_at)) // 1_000
        unreliable: Optional[Unreliability] = None
        if self._validation is not None:
            unreliable = Unreliability(UnreliabilityKind.NOT_VALIDATED)
        elif self.clock.accuracy().meets(self.config.max_time_diff) is False:
            unreliable = Unreliability(UnreliabilityKind.CLOCK_ACCURACY)
        elif s.dead_reckoned_since is not None:
            # Dead reckoned: bounded by the confidence (and the time, if set).
            latest = s.timestamp if s.timestamp.tai_micros() > now.tai_micros() else now
            duration_ms = max(0, latest.micros_since(s.dead_reckoned_since)) // 1_000
            limit = self.config.max_dead_reckoning
            too_long = limit is not None and duration_ms > _ms(limit)
            e = s.confidence.horizontal
            too_uncertain = (e is None or max(e.semi_major_m, e.semi_minor_m)
                             > self.config.max_dead_reckoning_confidence_m)
            if too_long or too_uncertain:
                unreliable = Unreliability(UnreliabilityKind.DEAD_RECKONING_LIMIT,
                                           duration_ms=duration_ms)
            else:
                unreliable = self._age_or_confidence(s, age_ms)
        elif self._no_fix:
            unreliable = Unreliability(UnreliabilityKind.NO_FIX)
        else:
            unreliable = self._age_or_confidence(s, age_ms)
        return s.evolve(unreliable=unreliable)

    def _age_or_confidence(self, s: KinematicState, age_ms: int) -> Optional[Unreliability]:
        if age_ms > _ms(self.config.max_age):
            return Unreliability(UnreliabilityKind.STALE, age_ms)
        e = s.confidence.horizontal
        limit = self.config.max_horizontal_confidence_m
        if limit is not None and e is not None and max(e.semi_major_m, e.semi_minor_m) > limit:
            return Unreliability(UnreliabilityKind.CONFIDENCE_LIMIT)
        return None


def _radius(s: KinematicState) -> float:
    e = s.confidence.horizontal
    return math.inf if e is None else max(e.semi_major_m, e.semi_minor_m)


def _propagate(s: KinematicState, t: ItsTimestamp) -> KinematicState:  # pylint: disable=too-many-locals
    """
    ``s`` moved to ``t``: along its heading at its speed, turning at its yaw rate
    (positive left, so the clockwise heading decreases) when known; position and heading
    confidences grown (6.1 NOTE 1; added, conservative, 6.3.1). The vertical
    position follows the vertical speed.
    """
    dt_s = t.micros_since(s.timestamp) / 1e6
    yaw_rate = s.motion.dynamics.yaw_rate_dps
    lat, lon, alt = s.latitude_deg, s.longitude_deg, s.altitude_m
    heading, confidence, motion = s.heading_deg, s.confidence, s.motion
    if s.horizontal_speed_mps is not None and s.heading_deg is not None:
        v, h = s.horizontal_speed_mps, s.heading_deg
        turn = (yaw_rate or 0.0) * dt_s  # degrees, anticlockwise
        # Chord of the arc: along the mean heading, length 2R sin(theta/2).
        mean = math.radians(h - turn / 2.0)
        half = math.radians(turn / 2.0)
        chord = v * dt_s * math.sin(half) / half if abs(half) > 1e-9 else v * dt_s
        lat, lon = offset_position(lat, lon, chord * math.sin(mean), chord * math.cos(mean))
        heading = (h - turn) % 360.0
        if motion.attitude is not None:
            motion = motion.evolve(attitude=replace(motion.attitude,
                                                    yaw_deg=(motion.attitude.yaw_deg - turn) % 360.0))
        # Along the heading: the speed error; across it: the heading error, growing with
        # the yaw rate error. Without confidences: v and 1 rad.
        along = confidence.speed_mps if confidence.speed_mps is not None else v
        heading_err: Optional[float] = None
        if confidence.heading_deg is not None:
            if yaw_rate is None:
                heading_err = confidence.heading_deg
            elif motion.confidence.yaw_rate_dps is not None:
                heading_err = confidence.heading_deg + motion.confidence.yaw_rate_dps * abs(dt_s)
        across = v * (1.0 if heading_err is None else min(math.radians(heading_err), math.pi))
        growth = abs(dt_s) * (along + across)
        if confidence.horizontal is not None:
            confidence = replace(confidence, horizontal=confidence.horizontal.inflated(growth))
        if yaw_rate is not None:
            confidence = replace(confidence, heading_deg=heading_err)
            if motion.confidence.yaw_deg is not None:
                cw = motion.confidence.yaw_rate_dps
                grown = math.inf if cw is None else motion.confidence.yaw_deg + cw * abs(dt_s)
                motion = motion.evolve(confidence=motion.confidence.evolve(yaw_deg=grown))
    if alt is not None and s.vertical_speed_mps is not None:
        alt = alt + s.vertical_speed_mps * dt_s
    return s.evolve(timestamp=t, latitude_deg=lat, longitude_deg=lon, altitude_m=alt,
                    heading_deg=heading, confidence=confidence, motion=motion)


def _longitudinal_speed(s: KinematicState) -> Optional[float]:
    """The speed along the vehicle's x axis: negative when driving backwards."""
    v = s.horizontal_speed_mps
    if v is None:
        return None
    return -v if s.motion.drive_direction is DriveDirection.BACKWARD else v


def _curvature_from_yaw_rate(s: KinematicState) -> Optional[Tuple[Curvature, Optional[float]]]:
    """
    Curvature = yaw rate / longitudinal speed (ISO 8855, positive left) with its 95 %
    confidence (yaw rate and speed errors, first order).
    """
    w = s.motion.dynamics.yaw_rate_dps
    vx = _longitudinal_speed(s)
    if w is None or vx is None or abs(vx) < CURVATURE_MIN_SPEED_MPS:
        return None
    k = math.radians(w) / vx
    cw = s.motion.confidence.yaw_rate_dps
    conf = None if cw is None else \
        (math.radians(cw) + abs(k) * (s.confidence.speed_mps or 0.0)) / abs(vx)
    return Curvature(k, True), conf


def _curvature_from_headings(prev: KinematicState, s: KinematicState
                             ) -> Optional[Tuple[Curvature, Optional[float]]]:
    """
    Curvature from the heading change between two fixes over the path between them
    (CurvatureCalculationMode yawRateNotUsed), positive left (the clockwise
    heading decreases), sign reversed when driving backwards. The path is the mean speed
    x the time between the fixes (the speeds are far more precise than the difference of
    two positions); without speeds, the distance between the positions. Its 95 %
    confidence: the two heading confidences over the path, plus |k| x the relative path
    error (speed confidences, or the two position confidences over the distance).
    """
    gap = s.timestamp.micros_since(prev.timestamp)
    if gap <= 0 or gap > CURVATURE_MAX_GAP // timedelta(microseconds=1):
        return None
    v1 = s.horizontal_speed_mps
    if (v1 is None or v1 < CURVATURE_MIN_SPEED_MPS
            or s.heading_deg is None or prev.heading_deg is None):
        return None
    relative_error: Optional[float] = None
    if prev.horizontal_speed_mps is not None:
        v = (prev.horizontal_speed_mps + v1) / 2.0
        path = v * gap / 1e6
        c0, c1 = prev.confidence.speed_mps, s.confidence.speed_mps
        if c0 is not None and c1 is not None:
            relative_error = (c0 + c1) / 2.0 / v
    else:
        path = distance_m(prev.latitude_deg, prev.longitude_deg, s.latitude_deg, s.longitude_deg)
        if prev.confidence.horizontal is not None and s.confidence.horizontal is not None:
            relative_error = (_radius(prev) + _radius(s)) / path if path > 0.0 else None
    if path < CURVATURE_MIN_DISTANCE_M:
        return None
    change = math.radians((s.heading_deg - prev.heading_deg + 540.0) % 360.0 - 180.0)
    sign = 1.0 if s.motion.drive_direction is DriveDirection.BACKWARD else -1.0
    k = sign * change / path
    h0, h1 = prev.confidence.heading_deg, s.confidence.heading_deg
    conf = None
    if h0 is not None and h1 is not None and relative_error is not None:
        conf = min(math.radians(h0 + h1), math.pi) / path + abs(k) * relative_error
    return Curvature(k, False), conf
