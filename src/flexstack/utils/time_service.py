from __future__ import annotations

import datetime
from typing import Callable, Optional

ITS_EPOCH = 1072915200
ITS_EPOCH_MS = ITS_EPOCH * 1000
ELAPSED_SECONDS = 5
ELAPSED_MILLISECONDS = ELAPSED_SECONDS * 1000

# Time source installed with TimeService.set_source (None: the system clock).
_time_source: Optional[Callable[[], float]] = None  # pylint: disable=invalid-name


class TimeService:
    """
    Time Service that provides the current time.

    Every clock read of the stack (message generation times, the IEEE 1609.2
    generationTime, certificate validity, LDM timestamps) goes through
    :meth:`TimeService.time`. It reads the system clock unless another source is
    installed with :meth:`TimeService.set_source`, e.g. the simulated clock of a
    discrete-event simulator or a GNSS-disciplined clock.

    Mirrors ``rustflexstack::security::time_service`` (``set_time_source`` /
    ``reset_time_source``).
    """

    @staticmethod
    def set_source(source: Callable[[], float]) -> None:
        """
        Install ``source`` as the clock of the whole stack (process-wide): it returns
        the current UTC time in seconds since the Unix epoch. Replaces any previous
        source.
        """
        global _time_source  # pylint: disable=global-statement
        _time_source = source

    @staticmethod
    def reset_source() -> None:
        """Go back to the system clock."""
        global _time_source  # pylint: disable=global-statement
        _time_source = None

    @staticmethod
    def time() -> float:
        """
        Get the current UTC Timestamp in Seconds, from the installed source (the
        system clock by default).

        Returns
        -------
        float
            UTC Timestamp in Seconds.
        """
        if _time_source is not None:
            return _time_source()
        return datetime.datetime.now(datetime.timezone.utc).timestamp()

    @staticmethod
    def timestamp_its() -> int:
        """
        Get the current ITS Timestamp in Milliseconds.

        Returns
        -------
        int
            ITS Timestamp in Milliseconds(with leap seconds added).
        """
        return int((TimeService.time() - ITS_EPOCH + ELAPSED_SECONDS) * 1000)
