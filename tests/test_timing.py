"""Task 4.19 — timing as a fingerprinting channel.

The instrument is asserted in BOTH directions, which is the project's standing convention: a
metric that reports "no disk penalty" for every responder is not a measurement, so the
control here is a responder that actually pays for its I/O.
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.eval.timing import (  # noqa: E402
    DISK_TOUCHING,
    MEMORY_ONLY,
    CommandTiming,
    TimingReport,
    measure,
    summarize,
    time_command,
)
from gnsr.honeypot.live_session import VirtualHost  # noqa: E402


def _honest(host: VirtualHost):
    """A responder that pays for disk-touching commands, as a real host must."""
    def responder(command: str) -> str:
        time.sleep(0.02 if command in DISK_TOUCHING else 0.0005)
        return host.run(command)
    return responder


# --- the instrument works in the direction that matters ----------------------
def test_the_control_that_pays_for_io_is_clean() -> None:
    """A responder that does the work must show a large penalty and NO tells.

    Without this, `no_disk_penalty` firing everywhere would be indistinguishable from the
    metric being broken.
    """
    report = measure(_honest(VirtualHost()), name="control", repeats=5)
    assert report.errors == []
    assert report.disk_penalty_ms > 10.0, report.disk_penalty_ms
    assert report.tells == [], report.tells
    assert report.disk_work_evident is True


def test_the_fake_surface_is_caught() -> None:
    report = measure(VirtualHost().run, name="VirtualHost", repeats=5)
    assert report.errors == []
    assert "no_disk_penalty" in report.tells
    assert "implausibly_fast_disk_command" in report.tells
    assert report.disk_work_evident is False


def test_the_penalty_is_a_difference_not_a_ratio() -> None:
    """A constant overhead added to BOTH groups must cancel out of the penalty.

    That is the whole reason the metric is a difference: over a transport, both command
    groups pay the same connection cost, and a ratio would compress toward 1 while a
    difference stays put.
    """
    host = VirtualHost()
    base = measure(host.run, name="base", repeats=5)

    def slowed(command: str) -> str:
        time.sleep(0.005)
        return host.run(command)

    padded = measure(slowed, name="padded", repeats=5)
    assert padded.disk_penalty_ms == pytest.approx(base.disk_penalty_ms, abs=0.5)


# --- a broken responder must not look fast -----------------------------------
def test_a_raising_responder_is_an_error_not_a_fast_reply() -> None:
    def broken(command: str) -> str:
        raise RuntimeError("boom")

    report = measure(broken, name="broken", repeats=3)
    assert report.errors
    assert report.tells == []
    assert report.commands == []


# --- the numbers themselves --------------------------------------------------
def test_time_command_records_every_sample() -> None:
    timing = time_command(lambda c: "ok", "echo probe", repeats=4)
    assert isinstance(timing, CommandTiming)
    assert timing.samples == 4
    assert timing.min_ms <= timing.mean_ms <= timing.max_ms
    assert timing.stdev_ms >= 0.0


def test_cv_is_zero_for_a_perfectly_regular_responder() -> None:
    timing = CommandTiming(command="x", samples=2, mean_ms=0.0, stdev_ms=0.0,
                           min_ms=0.0, max_ms=0.0)
    assert timing.cv == 0.0


def test_the_report_serialises_every_field_the_study_reads() -> None:
    report = measure(_honest(VirtualHost()), name="control", repeats=3)
    payload = report.as_dict()
    for key in ("responder", "disk_penalty_ms", "floor_ms", "cv", "tells", "errors",
                "disk_work_evident", "floor_is_implausible", "commands"):
        assert key in payload, key
    assert payload["disk_work_evident"] is True


def test_summarize_keys_on_the_responder_name() -> None:
    reports = [measure(_honest(VirtualHost()), name="control", repeats=3)]
    table = summarize(reports)
    assert set(table) == {"control"}
    assert table["control"]["tells"] == []


# --- the two command groups must not overlap --------------------------------
def test_the_command_groups_are_disjoint() -> None:
    assert not set(MEMORY_ONLY) & set(DISK_TOUCHING)


def test_a_disk_command_is_not_answered_from_shell_state() -> None:
    """Sanity: the disk group must name commands that genuinely imply I/O."""
    for command in DISK_TOUCHING:
        assert command.split()[0] in {"find", "du", "cat", "grep"}, command


# --- the metric reports a lower bound, and says so --------------------------
def test_a_near_zero_penalty_is_reported_as_not_evident() -> None:
    """`disk_work_evident` is False for a fabricated responder AND for an ambiguous one.

    The flag must not be read as proof: over a transport, a large constant delay compresses
    the penalty, so False means "no evidence of I/O", not "no I/O".
    """
    report = TimingReport(responder="x", repeats=1)
    assert report.disk_work_evident is False
    assert report.disk_penalty_ms == 0.0
    assert report.floor_is_implausible is True   # floor 0 with no samples
