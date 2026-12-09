"""
gpsd as the PoTi input of a real station.

:func:`watch` connects to gpsd and starts its JSON stream; :func:`feed` passes the reports
to a PoTi entity through a :class:`TpvSource` (fix -> ``update``, no fix ->
``report_no_fix``) and, when the station clock is a :class:`GnssClock`
(:func:`install_gnss_clock`), the PPS and TPV time samples to that clock; :func:`run`
does both until stopped, reconnecting when the connection drops (meanwhile the state is
flagged as without fix). Reports are read line by line (one JSON object per line).

Mirrors ``rustflexstack::facilities::poti::gpsd``.
"""

from __future__ import annotations

import json
import logging
import socket
import threading
from typing import Iterable, Optional, TextIO

from .entity import Poti
from .source import NoFix, PositionMeasurement, TpvSource
from .time import GnssClock

_LOG = logging.getLogger("poti.gpsd")


def watch_command(pps: bool) -> bytes:
    """The ?WATCH command: JSON reports, and PPS reports when ``pps``."""
    if pps:
        return b'?WATCH={"enable":true,"json":true,"pps":true}\n'
    return b'?WATCH={"enable":true,"json":true}\n'


def _host_port(addr: str) -> tuple:
    host, _, port = addr.rpartition(":")
    return (host, int(port)) if host else (addr, 2947)


def watch(addr: str, pps: bool = False) -> TextIO:
    """Connect to gpsd at ``addr`` ("host:port", port 2947 when absent) and start the JSON
    stream (with PPS reports when ``pps``); returns the stream as text lines."""
    sock = socket.create_connection(_host_port(addr), timeout=5)
    sock.sendall(watch_command(pps))
    sock.settimeout(10)
    return sock.makefile("r", encoding="utf-8", newline="\n")


def feed(lines: Iterable[str], poti: Poti, source: TpvSource,
         clock: Optional[GnssClock] = None) -> int:
    """Pass gpsd JSON ``lines`` to ``poti`` (and their time samples to ``clock``) until
    they end; returns the number of fixes."""
    fixes = 0
    for line in lines:
        try:
            report = json.loads(line)
        except ValueError:
            continue
        if not isinstance(report, dict):
            continue
        if clock is not None:
            # The arrival time of a TPV report, on the clock's local clock.
            sample = source.time_sample(report, clock.local_now())
            if sample is not None:
                clock.sync(sample)
        result = source.report(report)
        if isinstance(result, PositionMeasurement):
            poti.update(result)
            fixes += 1
        elif isinstance(result, NoFix):
            poti.report_no_fix()
    return fixes


def run(addr: str, poti: Poti, source: TpvSource, clock: Optional[GnssClock] = None,
        stop: Optional[threading.Event] = None) -> None:
    """Feed ``poti`` (and ``clock``) from gpsd at ``addr`` until ``stop`` is set,
    reconnecting every 2 s when the connection drops or cannot be made."""
    stop = stop if stop is not None else threading.Event()
    while not stop.is_set():
        try:
            with watch(addr, pps=clock is not None) as stream:
                feed(stream, poti, source, clock)
        except OSError as e:
            _LOG.warning("gpsd %s: %s", addr, e)
        poti.report_no_fix()
        stop.wait(2.0)
