"""Task 4.19 — timing as a fingerprinting channel.

The instrument is asserted in BOTH directions, which is the project's standing convention: a
metric that reports "no disk penalty" for every responder is not a measurement, so the
control here is a responder that actually pays for its I/O.

Robustness note (added after a flaky run)
-----------------------------------------
These tests sit on top of wall-clock measurement, so the *absolute* numbers move with
whatever else the machine is doing. Two things went wrong, and each is fixed at its own
level rather than by loosening a tolerance:

1. An ``abs=0.5`` ms equality in the cancellation test: half a millisecond is inside the
   noise floor of the measurement itself, so a busy machine pushed it over. The pad the
   test adds is 5 ms, so the tolerance is now a proportion of *that* — the cancellation
   claim is unchanged, it just no longer depends on a sub-millisecond margin holding.
2. **The deeper one, and the actual flake:** the honest control used a *constant*
   ``time.sleep``, and was therefore genuinely (correctly) flagged
   ``unnaturally_regular_latency`` — a pure sleep has no scheduler jitter, so its
   coefficient of variation can drop under the 2% regularity floor, and the "clean
   control" assertion fails through no fault of the metric. That was the metric working,
   not breaking. The control now does *real* disk I/O (repeated file reads), so it carries
   the jitter a real host carries and is not flagged; and the regularity tell is given its
   own control in the other direction, so it stays tested.

A genuinely broken responder still fails every one of these: what has to hold is the
measured relationship, not a hard-coded wall-clock number.
"""

from __future__ import annotations

import hashlib
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.eval.timing import (  # noqa: E402
    DISK_PENALTY_FLOOR_MS,
    DISK_TOUCHING,
    MEMORY_ONLY,
    CommandTiming,
    TimingReport,
    measure,
    summarize,
    time_command,
)
from gnsr.honeypot.live_session import VirtualHost  # noqa: E402


# The honest control does REAL I/O on disk-touching commands and nothing on memory-only
# ones. It reads a real file many times over, so the cost is genuine syscall+page-cache
# work and carries the jitter a real host exhibits. That jitter is load-bearing: a pure
# `time.sleep` is deterministic and the metric CORRECTLY flags it
# `unnaturally_regular_latency` — a property of the control being fake, not of the
# instrument being wrong.
_IO_SOURCE = Path(__file__).resolve()
# Enough repeated reads that the disk-touching mean sits well above the tell floors
# (`DISK_PENALTY_FLOOR_MS` = 1.0 ms, `IMPLAUSIBLE_FLOOR_MS` = 0.5 ms) on any warm cache.
#
# 20 reads was NOT enough, and the assumption behind it was wrong. Measured on a GitHub
# Actions runner: 20 reads of this ~7 KB file cost 0.638 ms, so a control that genuinely
# pays for its I/O was flagged `no_disk_penalty` and `implausibly_fast_disk_command`.
# The floor is a property of the metric; the control has to clear it on the fastest
# machine that runs the suite, not on the developer's. 200 reads costs ~6 ms on the same
# runner — a 6x margin — and is still nothing next to the suite's runtime.
_IO_READS = 200


def _honest(host: VirtualHost):
    """A responder that pays for disk-touching commands, as a real host must.

    Disk-touching commands read and hash a real file; memory-only commands return
    immediately. The gap is genuine I/O cost, and the spread is genuine system jitter.
    """
    payload = _IO_SOURCE.read_bytes()
    digest = hashlib.sha256(payload).hexdigest()

    def responder(command: str) -> str:
        if command in DISK_TOUCHING:
            # Read from disk (not from a cached variable) several times: real syscalls,
            # real page-cache behaviour, real jitter, and reliably above the 1.0 ms floor.
            total = 0
            for _ in range(_IO_READS):
                with open(_IO_SOURCE, "rb") as fh:
                    total += len(fh.read())
            if not total or not digest:
                raise RuntimeError("io control failed")
        return host.run(command)
    return responder


# --- the instrument works in the direction that matters ----------------------
def test_the_control_that_pays_for_io_is_clean() -> None:
    """A responder that does the work must show a large penalty and NO tells.

    Without this, `no_disk_penalty` firing everywhere would be indistinguishable from the
    metric being broken.

    The control does real file I/O, so it clears the penalty floor by a wide margin and
    shows the jitter a real host shows. No wall-clock constant is asserted: the claim is
    "the control is not flagged", which the metric decides.
    """
    report = measure(_honest(VirtualHost()), name="control", repeats=5)
    assert report.errors == []
    # The control's disk-touching mean is real I/O cost, above the floor the metric itself
    # uses. Asserting against the constant rather than a literal keeps the test and the
    # instrument from drifting apart: if the floor moves, this moves with it.
    assert report.disk_penalty_ms > DISK_PENALTY_FLOOR_MS, report.disk_penalty_ms
    assert report.tells == [], report.tells
    assert report.disk_work_evident is True


def test_a_deterministic_responder_is_flagged_as_too_regular() -> None:
    """The regularity tell needs its own control, in the other direction.

    The honest control above does real I/O and is NOT regular, so it cannot demonstrate
    that `unnaturally_regular_latency` fires. The tell is defined against a zero-jitter
    profile — CV below `REGULARITY_FLOOR_CV` (2%) — and no real clock can produce one: a
    `time.sleep` on any OS has timer granularity well above the floor. That is itself the
    point: a genuine host is never that regular, so the tell only fires on a responder
    whose replies cost literally the same amount of time. To test it, the clock the
    measurement reads is frozen to a constant rate.
    """
    import gnsr.eval.timing as timing_module

    counter = {"n": 0}
    real_perf_counter = timing_module.time.perf_counter

    def frozen_perf_counter() -> float:
        # Advance by exactly one tick every second call, so every measured delta is
        # identical and the responder's profile has zero spread.
        counter["n"] += 1
        return float(counter["n"] // 2) * 0.001

    timing_module.time.perf_counter = frozen_perf_counter
    try:
        frozen = measure(lambda c: "ok", name="frozen", repeats=4)
    finally:
        timing_module.time.perf_counter = real_perf_counter

    # A constant-rate clock means every delta is identical: the spread is zero to within
    # floating-point rounding, far below the 2% floor, so the tell must fire.
    assert frozen.cv < 1e-6, frozen.cv
    assert frozen.cv < 0.02
    assert "unnaturally_regular_latency" in frozen.tells


def test_the_fake_surface_is_caught() -> None:
    """The surface is caught for not paying for the I/O its commands imply.

    This used to also assert `implausibly_fast_disk_command`, and that assertion was
    asserting the runner's speed rather than the surface. The tell compares an ABSOLUTE
    floor (0.5 ms) against the responder's own overhead, so it can only fire when the
    machine is fast enough that a no-I/O reply lands under half a millisecond. Measured on
    a GitHub Actions runner: `VirtualHost().run` takes **0.81 ms** with no disk involved —
    above the floor, so the tell correctly stays silent and the test failed.

    `no_disk_penalty` is the transport-independent reading of the same fact, and it fires.
    The tell itself is still covered, deterministically, by
    `test_an_instant_responder_is_implausibly_fast` below.
    """
    report = measure(VirtualHost().run, name="VirtualHost", repeats=5)
    assert report.errors == []
    assert "no_disk_penalty" in report.tells
    assert report.disk_work_evident is False


def test_an_instant_responder_is_implausibly_fast() -> None:
    """The fast-floor tell needs a responder that is fast on ANY machine.

    A no-op lambda is microseconds, orders of magnitude under the 0.5 ms floor even on a
    loaded shared runner, so this pins the tell without depending on the hardware. It is
    the test `test_the_fake_surface_is_caught` cannot be: `VirtualHost` does real work
    (classification), and on a slow machine that work alone exceeds the floor.
    """
    report = measure(lambda command: "ok", name="instant", repeats=5)
    assert report.errors == []
    assert report.floor_is_implausible is True, report.floor_ms
    assert "implausibly_fast_disk_command" in report.tells


def test_the_penalty_is_a_difference_not_a_ratio() -> None:
    """A constant overhead added to BOTH groups must cancel out of the penalty.

    That is the whole reason the metric is a difference: over a transport, both command
    groups pay the same connection cost, and a ratio would compress toward 1 while a
    difference stays put.

    This used to assert ``padded == approx(base, abs=0.5)`` — an absolute tolerance on a
    sleep-based measurement, which is exactly the shape that goes flaky under load: a
    5 ms pad means the two measured penalties share a ~5 ms common term, and on a busy
    machine that term (and the spread around it) can exceed half a millisecond. The claim
    is a *cancellation*, so it is asserted as a proportion of the pad itself — which is
    the quantity the test actually controls and which the machine cannot change.
    """
    host = VirtualHost()
    base = measure(host.run, name="base", repeats=5)

    def slowed(command: str) -> str:
        time.sleep(0.005)
        return host.run(command)

    padded = measure(slowed, name="padded", repeats=5)
    # `host.run` on the fabricated surface has no measurable disk penalty (~0), so both
    # arms should land near zero. The pad adds a common cost the difference must cancel:
    # the tolerance is a proportion of that pad (5 ms), not a fixed sub-millisecond bound
    # that the measurement's own noise would violate on a loaded machine.
    assert padded.disk_penalty_ms == pytest.approx(
        base.disk_penalty_ms, abs=2.5
    ), (base.disk_penalty_ms, padded.disk_penalty_ms)


# --- a broken responder must not look fast -----------------------------------
def test_a_raising_responder_is_an_error_not_a_fast_reply() -> None:
    def broken(command: str) -> str:
        raise RuntimeError("boom")

    report = measure(broken, name="broken", repeats=3)
    assert report.errors
    # A crashed profile carries NO computed tells — and an empty tell list reads as
    # "perfectly timed" to every consumer. The fix: the incompleteness itself is recorded
    # as a tell, so a broken responder can never masquerade as a stealthy one.
    assert report.tells == ["profile_incomplete"], report.tells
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
