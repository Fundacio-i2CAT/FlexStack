"""
PoTi time information management (ETSI EN 302 890-2 V2.1.1 clauses 5.4.5 to 5.4.7
and 6.3.4).

- :class:`ItsTimestamp`: ITS time, based on TAI, epoch 2004-01-01T00:00:00Z, in
  microseconds. Conversions to and from UTC use the leap-second table
  (:data:`LEAP_SECONDS`), including the inserted second (``23:59:60``), which Unix
  time cannot represent.
- The CDD / GeoNetworking / IEEE 1609.2 encodings of an instant (TimestampIts,
  GenerationDeltaTime, TST, Time64, Time32) and their inverses.
- :class:`StationClock`: the station's estimate of ITS time and of its accuracy,
  checked against ``pPoTiMaxTimeDiff`` (:data:`P_POTI_MAX_TIME_DIFF`, 20 ms).
- :class:`GnssClock`: a station clock synchronised with an external time service
  (GNSS PPS or fix times, clause 5.4.6), with its accuracy estimate.

Mirrors ``rustflexstack::facilities::poti::time``.
"""

from __future__ import annotations

import re
import subprocess
import threading
import time as _host_time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import timedelta
from enum import Enum
from typing import Callable, List, Optional

from ...utils.time_service import TimeService

#: Unix time (UTC, s) of the ITS epoch, 2004-01-01T00:00:00Z.
ITS_EPOCH_UNIX_S = 1_072_915_200
_US = 1_000_000

#: Unix times (UTC, s) from which one more leap second separates TAI from UTC, since
#: the ITS epoch: the leap seconds inserted at the end of 2005-12-31, 2008-12-31,
#: 2012-06-30, 2015-06-30 and 2016-12-31 (IERS Bulletin C). ITS time is then
#: ``UTC - epoch + n`` with ``n`` the entries at or before the instant (5 since
#: 2017-01-01). Add an entry when the IERS announces a new leap second.
LEAP_SECONDS = (
    1_136_073_600,  # 2006-01-01
    1_230_768_000,  # 2009-01-01
    1_341_100_800,  # 2012-07-01
    1_435_708_800,  # 2015-07-01
    1_483_228_800,  # 2017-01-01
)


def leap_seconds_at_unix_us(unix_us: int) -> int:
    """Leap seconds between the ITS epoch and the UTC instant ``unix_us``."""
    unix_s = unix_us // _US
    return sum(1 for t in LEAP_SECONDS if t <= unix_s)


class TimeError(ValueError):
    """Error of the PoTi time conversions."""


class BeforeItsEpoch(TimeError):
    """The instant is before the ITS epoch."""


class InvalidUtc(TimeError):
    """Not a valid UTC date / time (e.g. second 60 outside a leap second)."""


class MaxTimeDiffTooLarge(TimeError):
    """A pPoTiMaxTimeDiff above the 20 ms of EN 302 890-2 clause 6.3.4."""


@dataclass(frozen=True)
class UtcParts:
    """A UTC calendar time; ``second`` is 60 during a leap second."""

    year: int
    month: int
    day: int
    hour: int
    minute: int
    second: int
    microsecond: int


def _days_from_civil(year: int, month: int, day: int) -> int:
    """Days since 1970-01-01 of a proleptic Gregorian date (H. Hinnant)."""
    y = year - 1 if month <= 2 else year
    era = y // 400
    yoe = y - era * 400
    doy = (153 * (month - 3 if month > 2 else month + 9) + 2) // 5 + day - 1
    doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    return era * 146_097 + doe - 719_468


def _civil_from_days(days: int) -> tuple:
    """Proleptic Gregorian date of a day count since 1970-01-01 (H. Hinnant)."""
    z = days + 719_468
    era = z // 146_097
    doe = z - era * 146_097
    yoe = (doe - doe // 1460 + doe // 36_524 - doe // 146_096) // 365
    doy = doe - (365 * yoe + yoe // 4 - yoe // 100)
    mp = (5 * doy + 2) // 153
    day = doy - (153 * mp + 2) // 5 + 1
    month = mp + 3 if mp < 10 else mp - 9
    year = yoe + era * 400 + (1 if month <= 2 else 0)
    return year, month, day


def _days_in_month(year: int, month: int) -> int:
    if month in (1, 3, 5, 7, 8, 10, 12):
        return 31
    if month in (4, 6, 9, 11):
        return 30
    return 29 if (year % 4 == 0 and year % 100 != 0) or year % 400 == 0 else 28


def _is_valid_utc(p: UtcParts) -> bool:
    """Calendar and clock fields in range (second 60 is checked by the caller)."""
    date_ok = 1 <= p.month <= 12 and 1 <= p.day <= _days_in_month(p.year, p.month)
    clock_ok = 0 <= p.hour <= 23 and 0 <= p.minute <= 59 and 0 <= p.second <= 60
    return date_ok and clock_ok and 0 <= p.microsecond <= 999_999


_ISO8601 = re.compile(r"^(-?\d+)-(\d+)-(\d+)T(\d+):(\d+):(\d+)(?:\.(\d*))?Z$")


@dataclass(frozen=True, order=True)
class ItsTimestamp:
    """
    An instant of ITS time (EN 302 890-2 clause 5.4.5): TAI microseconds since
    2004-01-01T00:00:00Z.
    """

    tai_us: int = 0

    @classmethod
    def from_tai_micros(cls, tai_us: int) -> "ItsTimestamp":
        """From TAI microseconds since the ITS epoch."""
        return cls(tai_us)

    def tai_micros(self) -> int:
        """TAI microseconds since the ITS epoch."""
        return self.tai_us

    @classmethod
    def from_unix_utc_micros(cls, unix_us: int) -> "ItsTimestamp":
        """
        From a Unix time (UTC µs). Unix time skips the inserted leap seconds, which
        are added here from :data:`LEAP_SECONDS`.
        """
        since_epoch = unix_us - ITS_EPOCH_UNIX_S * _US
        if since_epoch < 0:
            raise BeforeItsEpoch("instant before the ITS epoch")
        return cls(since_epoch + leap_seconds_at_unix_us(unix_us) * _US)

    @classmethod
    def from_utc_parts(cls, p: UtcParts) -> "ItsTimestamp":
        """
        From a UTC calendar time; ``second`` may be 60 at the end of a day that ends
        with a leap second (:data:`LEAP_SECONDS`).
        """
        if not _is_valid_utc(p):
            raise InvalidUtc(f"invalid UTC time: {p}")
        unix_s = (_days_from_civil(p.year, p.month, p.day) * 86_400
                  + p.hour * 3600 + p.minute * 60 + min(p.second, 59))
        if unix_s < 0:
            raise BeforeItsEpoch("instant before the ITS epoch")
        if p.second == 60:
            # Only 23:59:60 of a day followed by a leap second exists.
            if p.hour != 23 or p.minute != 59 or (unix_s + 1) not in LEAP_SECONDS:
                raise InvalidUtc(f"invalid UTC time: {p}")
            last = cls.from_unix_utc_micros(unix_s * _US)  # 23:59:59
            return cls(last.tai_us + _US + p.microsecond)
        return cls.from_unix_utc_micros(unix_s * _US + p.microsecond)

    @classmethod
    def parse_iso8601_utc(cls, text: str) -> "ItsTimestamp":
        """
        Parse an ISO 8601 UTC time ``YYYY-MM-DDTHH:MM:SS[.ffffff]Z``, as in a gpsd TPV
        ``time`` (second 60 during a leap second; fraction truncated to µs).
        """
        m = _ISO8601.match(text)
        if m is None:
            raise InvalidUtc(f"invalid UTC time: {text}")
        fraction = (m.group(7) or "")[:6]
        microsecond = int(fraction.ljust(6, "0")) if fraction else 0
        return cls.from_utc_parts(UtcParts(
            int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4)),
            int(m.group(5)), int(m.group(6)), microsecond))

    def _leap_state(self) -> tuple:
        """
        Leap-second count ``n`` that applies to this instant, and whether the instant
        lies inside an inserted leap second.
        """
        for n in range(len(LEAP_SECONDS), -1, -1):
            unix_us = self.tai_us + ITS_EPOCH_UNIX_S * _US - n * _US
            if unix_us >= 0 and leap_seconds_at_unix_us(unix_us) == n:
                return n, False
        # Inside the leap second before LEAP_SECONDS[k]: TAI already counts it, UTC
        # (and Unix time) does not.
        for k, leap in enumerate(LEAP_SECONDS):
            start = (leap - ITS_EPOCH_UNIX_S + k) * _US
            if start <= self.tai_us < start + _US:
                return k, True
        raise AssertionError("an ITS instant is either a UTC instant or a leap second")

    def to_utc_parts(self) -> UtcParts:
        """UTC calendar time of this instant (second 60 inside a leap second)."""
        n, in_leap = self._leap_state()
        unix_us = self.tai_us + ITS_EPOCH_UNIX_S * _US - n * _US
        # Inside a leap second, unix_us is in the second after it: show 23:59:60.
        shown_us = unix_us - _US if in_leap else unix_us
        secs = shown_us // _US
        year, month, day = _civil_from_days(secs // 86_400)
        sod = secs % 86_400
        return UtcParts(year, month, day, sod // 3600, sod % 3600 // 60,
                        60 if in_leap else sod % 60, shown_us % _US)

    def to_unix_utc_micros(self) -> int:
        """
        Unix time (UTC µs) of this instant. Unix time cannot represent a leap second:
        an instant inside one maps to the first instant after it.
        """
        n, in_leap = self._leap_state()
        if in_leap:
            return LEAP_SECONDS[n] * _US
        return self.tai_us + ITS_EPOCH_UNIX_S * _US - n * _US

    def add_micros(self, micros: int) -> "ItsTimestamp":
        """``self + micros``."""
        return ItsTimestamp(self.tai_us + micros)

    def micros_since(self, earlier: "ItsTimestamp") -> int:
        """Signed difference ``self - earlier`` in microseconds."""
        return self.tai_us - earlier.tai_us

    # ── Encodings (TS 102 894-2 CDD, EN 302 636-4-1, IEEE 1609.2) ──────────────

    def timestamp_its_millis(self) -> int:
        """TimestampIts (CDD): TAI milliseconds since the ITS epoch."""
        return self.tai_us // 1_000

    def generation_delta_time(self) -> int:
        """GenerationDeltaTime (EN 302 637-2): TimestampIts mod 65 536."""
        return self.timestamp_its_millis() % 65_536

    def tst_millis(self) -> int:
        """TST of a GeoNetworking position vector (EN 302 636-4-1): TimestampIts mod 2**32."""
        return self.timestamp_its_millis() % 2**32

    def time64_micros(self) -> int:
        """IEEE 1609.2 Time64: TAI microseconds since the ITS epoch."""
        return self.tai_us

    def time32_secs(self) -> int:
        """IEEE 1609.2 Time32: TAI seconds since the ITS epoch."""
        return self.tai_us // _US

    @classmethod
    def from_timestamp_its_millis(cls, ms: int) -> "ItsTimestamp":
        """From a TimestampIts (CDD, ms)."""
        return cls(ms * 1_000)

    @classmethod
    def from_time64_micros(cls, us: int) -> "ItsTimestamp":
        """From an IEEE 1609.2 Time64 (µs)."""
        return cls(us)

    @classmethod
    def from_time32_secs(cls, s: int) -> "ItsTimestamp":
        """From an IEEE 1609.2 Time32 (s)."""
        return cls(s * _US)

    @classmethod
    def from_generation_delta_time(cls, gdt: int, near: "ItsTimestamp") -> "ItsTimestamp":
        """
        The instant (ms resolution) with this GenerationDeltaTime closest to ``near``,
        e.g. the reception time of a CAM.
        """
        return cls.from_timestamp_its_millis(
            _resolve_wrapped(gdt, 1 << 16, near.timestamp_its_millis()))

    @classmethod
    def from_tst(cls, tst: int, near: "ItsTimestamp") -> "ItsTimestamp":
        """The instant (ms resolution) with this TST closest to ``near``."""
        return cls.from_timestamp_its_millis(
            _resolve_wrapped(tst, 1 << 32, near.timestamp_its_millis()))


def _resolve_wrapped(wrapped: int, modulus: int, near: int) -> int:
    """The value ≡ ``wrapped`` (mod ``modulus``) closest to ``near`` (never negative)."""
    base = near - near % modulus + wrapped
    candidates = [v for v in (base - modulus, base, base + modulus) if v >= 0]
    return min(candidates, key=lambda v: abs(v - near))


# ── Station clock (EN 302 890-2 clause 6.3.4) ──────────────────────────────────

#: pPoTiMaxTimeDiff: the maximum error of the station clock, 20 ms or less
#: (EN 302 890-2 clause 6.3.4).
P_POTI_MAX_TIME_DIFF = timedelta(milliseconds=20)


class MaxTimeDiff:
    """
    The pPoTiMaxTimeDiff a station is held to: :data:`P_POTI_MAX_TIME_DIFF` or a
    stricter value required by a service-specific standard.
    """

    def __init__(self, limit: timedelta = P_POTI_MAX_TIME_DIFF) -> None:
        if limit > P_POTI_MAX_TIME_DIFF:
            raise MaxTimeDiffTooLarge(
                f"pPoTiMaxTimeDiff {limit} above 20 ms (EN 302 890-2 6.3.4)")
        self.limit = limit

    def __eq__(self, other: object) -> bool:
        return isinstance(other, MaxTimeDiff) and other.limit == self.limit

    def __repr__(self) -> str:
        return f"MaxTimeDiff({self.limit!r})"


@dataclass(frozen=True)
class ClockAccuracy:
    """
    Estimated absolute accuracy of a station clock: the maximum of
    |station clock - ITS time| (EN 302 890-2 clauses 6.1, 6.3.4). ``error`` is None
    when no estimate is available (e.g. an unsynchronised host clock).
    """

    error: Optional[timedelta] = None

    @classmethod
    def known(cls, error: timedelta) -> "ClockAccuracy":
        """An estimated maximum error."""
        return cls(error)

    @classmethod
    def unknown(cls) -> "ClockAccuracy":
        """No estimate available."""
        return cls(None)

    def meets(self, limit: MaxTimeDiff) -> Optional[bool]:
        """
        Whether the station clock error is below ``limit`` (clause 6.3.4 requires
        strictly less); None when the accuracy is unknown.
        """
        if self.error is None:
            return None
        return self.error < limit.limit


class StationClock(ABC):
    """
    The station clock: the ITS-S estimate of ITS time, the time reference of the
    PoTi entity (EN 302 890-2 clause 6.3.4), with its accuracy (6.1).
    """

    @abstractmethod
    def now(self) -> ItsTimestamp:
        """The current ITS time according to this station."""

    @abstractmethod
    def accuracy(self) -> ClockAccuracy:
        """Estimated maximum |station clock - ITS time|."""


class SystemClock(StationClock):
    """
    The station clock of the stack's time source (:class:`TimeService`: the host
    clock, or a source installed with ``TimeService.set_source``, e.g. a simulator),
    with a configured accuracy (unknown by default).
    """

    def __init__(self, accuracy: Optional[ClockAccuracy] = None) -> None:
        self._accuracy = accuracy if accuracy is not None else ClockAccuracy.unknown()

    def now(self) -> ItsTimestamp:
        return ItsTimestamp.from_unix_utc_micros(round(TimeService.time() * _US))

    def accuracy(self) -> ClockAccuracy:
        return self._accuracy


# ── GNSS-disciplined station clock (EN 302 890-2 clause 5.4.6) ─────────────────

@dataclass(frozen=True)
class TimeSample:
    """
    One comparison of an external time service with the local clock: at the instant
    the local clock read ``local_unix_us``, ITS time was ``gnss`` (+- ``uncertainty``,
    its accuracy).
    """

    gnss: ItsTimestamp
    local_unix_us: int
    uncertainty: timedelta


@dataclass(frozen=True)
class GnssClockConfig:
    """Configuration of a :class:`GnssClock`."""

    #: Bound of the local oscillator's frequency error (parts per million): the
    #: accuracy grows by this much of the time since the last sample (holdover).
    drift_ppm: float = 50.0
    #: Samples less accurate than this are not used (reliability).
    max_sample_uncertainty: timedelta = field(default_factory=lambda: timedelta(seconds=1))
    #: Consecutive mutually consistent samples that disagree with the clock before the
    #: clock steps to them (integrity: a single outlier is ignored, a real step of the
    #: time service is followed).
    step_confirmations: int = 3


class SyncOutcome(Enum):
    """What :meth:`GnssClock.sync` did with a sample."""

    #: The clock follows the sample.
    ACCEPTED = "accepted"
    #: The sample's uncertainty exceeds ``max_sample_uncertainty``.
    REJECTED_UNCERTAIN = "rejected_uncertain"
    #: The clock is already more accurate than the sample.
    REJECTED_LESS_ACCURATE = "rejected_less_accurate"
    #: The sample disagrees with the clock beyond both accuracies (pending
    #: confirmation of a step).
    REJECTED_OUTLIER = "rejected_outlier"


@dataclass(frozen=True)
class _Discipline:
    #: ITS us - local Unix us.
    offset_us: int
    synced_at_local_us: int
    uncertainty: timedelta


class GnssClock(StationClock):
    """
    A station clock synchronised with an external time service (GNSS PPS or fix
    times, 5.4.6): ITS time = local clock + the offset of the last accepted sample,
    with accuracy = the sample's uncertainty + ``drift_ppm`` x the time since (6.1: the
    ITS-S estimates its time accuracy). Before the first sample it reads the local
    clock as UTC, with unknown accuracy.

    Samples carry ITS time (TAI), so the clock is continuous through UTC leap seconds
    even if the local clock is stepped (5.4.6 NOTE).

    Meeting pPoTiMaxTimeDiff (20 ms) needs PPS samples: TPV fix times alone give about
    250 ms (:data:`~flexstack.facilities.poti.source.TPV_SYNC_LATENCY_BOUND`). Where the
    host clock is already disciplined by GNSS + PPS (e.g. chrony), use
    :class:`SystemClock` with that accuracy instead.

    Mirrors ``rustflexstack::facilities::poti::time::GnssClock``.
    """

    def __init__(self, config: Optional[GnssClockConfig] = None,
                 local: Optional[Callable[[], int]] = None) -> None:
        """``local``: the local clock in Unix us (default: the stack's time source)."""
        self.config = config if config is not None else GnssClockConfig()
        self._local = local if local is not None else (lambda: round(TimeService.time() * _US))
        self._lock = threading.Lock()
        self._discipline: Optional[_Discipline] = None
        self._outliers: List[int] = []

    def local_now(self) -> int:
        """The local clock (Unix us) the samples are compared with, e.g. to stamp the
        arrival of a report (:func:`flexstack.facilities.poti.gpsd.feed`)."""
        return self._local()

    def sync(self, sample: TimeSample) -> SyncOutcome:
        """Take a sample into account (accuracy, integrity, reliability: 5.4.6)."""
        if sample.uncertainty > self.config.max_sample_uncertainty:
            return SyncOutcome.REJECTED_UNCERTAIN
        offset = sample.gnss.tai_micros() - sample.local_unix_us
        new = _Discipline(offset, sample.local_unix_us, sample.uncertainty)
        with self._lock:
            current = self._discipline
            if current is None:
                self._discipline = new
                return SyncOutcome.ACCEPTED
            accuracy_then = self._accuracy_at(current, sample.local_unix_us)
            disagreement = timedelta(microseconds=abs(offset - current.offset_us))
            if disagreement > accuracy_then + sample.uncertainty:
                # Consistent with the previous outliers? Then it may be a real step.
                if self._outliers and timedelta(
                        microseconds=abs(offset - self._outliers[-1])) > sample.uncertainty * 2:
                    self._outliers.clear()
                self._outliers.append(offset)
                if len(self._outliers) >= self.config.step_confirmations:
                    self._outliers.clear()
                    self._discipline = new
                    return SyncOutcome.ACCEPTED
                return SyncOutcome.REJECTED_OUTLIER
            self._outliers.clear()
            if sample.uncertainty > accuracy_then:
                return SyncOutcome.REJECTED_LESS_ACCURATE
            self._discipline = new
            return SyncOutcome.ACCEPTED

    def _accuracy_at(self, d: _Discipline, local_us: int) -> timedelta:
        elapsed_s = max(0, local_us - d.synced_at_local_us) / _US
        return d.uncertainty + timedelta(seconds=elapsed_s * self.config.drift_ppm * 1e-6)

    def now(self) -> ItsTimestamp:
        local = self._local()
        with self._lock:
            d = self._discipline
        if d is None:
            try:
                return ItsTimestamp.from_unix_utc_micros(local)
            except TimeError:
                return ItsTimestamp.from_tai_micros(0)
        return ItsTimestamp.from_tai_micros(max(0, local + d.offset_us))

    def accuracy(self) -> ClockAccuracy:
        with self._lock:
            d = self._discipline
        if d is None:
            return ClockAccuracy.unknown()
        return ClockAccuracy.known(self._accuracy_at(d, self._local()))


# ── One station clock (EN 302 890-2 clause 5.4.6): chrony or GNSS clock ──────

def chrony_tracking_accuracy(csv: str) -> ClockAccuracy:
    """
    The accuracy bound of a ``chronyc -c tracking`` report: the absolute system time
    offset plus the root dispersion plus half the root delay (chronyc manual,
    ``tracking``). The CSV is expected in the order of the ``tracking`` report (reference
    ID, name, stratum, reference time, system time, last offset, RMS offset, frequency,
    residual frequency, skew, root delay, root dispersion, update interval, leap status);
    anything else, and "Not synchronised", gives an unknown accuracy. The CSV layout is not
    documented by chrony's manual; this order, the signed system time offset and the long
    leap status strings are those of chrony's ``client.c`` (``process_cmd_tracking``,
    ``print_report`` in CSV mode; checked 2026-12-01), and the parser also checks the field
    count and leap status.
    """
    fields = [f.strip() for f in csv.strip().split(",")]
    if len(fields) != 14 or fields[13] not in ("Normal", "Insert second", "Delete second"):
        return ClockAccuracy.unknown()
    try:
        offset, delay, dispersion = float(fields[4]), float(fields[10]), float(fields[11])
    except ValueError:
        return ClockAccuracy.unknown()
    return ClockAccuracy.known(timedelta(seconds=abs(offset) + abs(dispersion) + 0.5 * abs(delay)))


def _chronyc_tracking() -> Optional[str]:
    try:
        out = subprocess.run(["chronyc", "-c", "tracking"], capture_output=True, text=True,
                             timeout=5, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    return out.stdout if out.returncode == 0 else None


class ChronyClock(StationClock):
    """
    The station clock of a host whose clock chrony disciplines (with GNSS + PPS: the
    recommended set-up): the time of the stack's time
    source (the host clock), with the accuracy chrony reports
    (:func:`chrony_tracking_accuracy`), read at most every ``refresh`` and grown by
    ``drift_ppm`` x the time since (unknown when chrony is not available or not
    synchronised). Mirrors ``rustflexstack::facilities::poti::time::ChronyClock``.
    """

    def __init__(self, tracking: Optional[Callable[[], Optional[str]]] = None,
                 refresh: timedelta = timedelta(seconds=10), drift_ppm: float = 50.0) -> None:
        self._tracking = tracking if tracking is not None else _chronyc_tracking
        self._refresh_us = refresh // timedelta(microseconds=1)
        self._drift_ppm = drift_ppm
        self._lock = threading.Lock()
        self._cache: Optional[tuple] = None

    def now(self) -> ItsTimestamp:
        return SystemClock().now()

    def accuracy(self) -> ClockAccuracy:
        now_us = round(TimeService.time() * _US)
        with self._lock:
            if self._cache is None or now_us - self._cache[0] >= self._refresh_us:
                csv = self._tracking()
                self._cache = (now_us, ClockAccuracy.unknown() if csv is None
                               else chrony_tracking_accuracy(csv))
            at, accuracy = self._cache
        if accuracy.error is None:
            return accuracy
        elapsed_s = max(0, now_us - at) / _US
        return ClockAccuracy.known(accuracy.error
                                   + timedelta(seconds=elapsed_s * self._drift_ppm * 1e-6))


def install_gnss_clock(config: Optional[GnssClockConfig] = None) -> GnssClock:
    """
    Make a :class:`GnssClock` the one station clock of the process (for hosts where
    chrony cannot run): it is installed as the
    stack's time source (:meth:`TimeService.set_source`), so PoTi, security, timers and
    the LDM all read it. Its local clock is the host clock read directly (not the time
    source, which it replaces). Feed it with :meth:`GnssClock.sync` (PPS samples for
    20 ms); undo with :meth:`TimeService.reset_source`. PoTi should use the returned clock
    as its station clock, for the accuracy. Mirrors ``install_gnss_clock``.
    """
    clock = GnssClock(config, local=lambda: round(_host_time.time() * _US))
    TimeService.set_source(lambda: clock.now().to_unix_utc_micros() / _US)
    return clock
