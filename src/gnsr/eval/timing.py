"""Phase 4 / Task 4.19 — timing as a fingerprinting channel.

Why this exists
---------------
Tasks 4.13–4.18 closed every *semantic* tell: the replies a fabricated host produces. Timing
is a different channel. A real host's latency is a function of work it actually does — a
filesystem walk costs syscalls, a 1 MB read costs I/O, a page-cache hit does not. A fabricated
host does none of that, so it answers `find / -name passwd` in the same time it answers `echo`.

An attacker with a stopwatch and a baseline can separate the two, and this is the one
fingerprinting surface the probe suite cannot cover: a probe inspects a REPLY, and timing is
not in the reply.

What is measured
----------------
Three quantities, all relative, because absolute latency is a property of the machine the
measurement runs on and therefore not comparable across deployments:

* ``disk_penalty_ms`` — the mean latency of a disk-touching command MINUS the mean latency of
  a memory-only one. A real host shows a large positive value; a fabricated host shows ~0.
  This is the headline: it is a *difference*, so transport overhead common to both cancels.
* ``cv`` — the coefficient of variation of repeated identical commands. A real host's latency
  varies with the scheduler and the page cache; a deterministic responder does not.
* ``floor_ms`` — the fastest observed disk-touching command. A filesystem walk cannot be
  faster than the syscalls it needs, so an implausibly low floor is itself a tell.

Honest limits
-------------
Over an SSH transport both commands pay the same connection cost, so ``disk_penalty_ms`` is
compressed by whatever that cost is. The metric is therefore only conclusive for a
same-host responder; over the wire it is a lower bound. That is stated rather than hidden,
and it is why this is a METRIC and not a probe in ``detectability.py`` — a probe asserting
"fires = tell" would be wrong for half the responders it could be pointed at.

The mitigation is not implemented. Modelling real I/O costs means modelling the I/O, which is
a fidelity project of its own; injecting jitter would make the surface slower without making
it *right*, and it would break the determinism the offline artifacts depend on.
"""

from __future__ import annotations

import statistics
import time
from dataclasses import dataclass, field
from typing import Callable

Responder = Callable[[str], str]

# Commands that cannot touch a disk: they are answered from the shell's own state.
MEMORY_ONLY: tuple[str, ...] = ("echo probe", "whoami", "pwd", "id")

# Commands that MUST do I/O on a real host. `find /` walks the whole tree, `cat` reads a
# file, `du` stats a tree, `grep -r` reads every file it visits.
DISK_TOUCHING: tuple[str, ...] = (
    "find / -name passwd",
    "du -sh /usr",
    "cat /usr/bin/bash",
    "grep -r root /etc",
)

# A filesystem walk cannot complete faster than the syscalls it issues. This floor is
# deliberately generous — a warm cache on a fast machine is quick — so the metric fires only
# on a responder that is not doing the work at all.
IMPLAUSIBLE_FLOOR_MS = 0.5
# A real host's repeated latency is not constant. Below this, the responder is deterministic.
REGULARITY_FLOOR_CV = 0.02
# Below this, disk-touching work costs the same as no work.
DISK_PENALTY_FLOOR_MS = 1.0


@dataclass
class CommandTiming:
    command: str
    samples: int
    mean_ms: float
    stdev_ms: float
    min_ms: float
    max_ms: float

    @property
    def cv(self) -> float:
        """Coefficient of variation. 0 means perfectly regular."""
        return self.stdev_ms / self.mean_ms if self.mean_ms > 0 else 0.0

    def as_dict(self) -> dict:
        return {
            "command": self.command,
            "samples": self.samples,
            "mean_ms": round(self.mean_ms, 4),
            "stdev_ms": round(self.stdev_ms, 4),
            "min_ms": round(self.min_ms, 4),
            "max_ms": round(self.max_ms, 4),
            "cv": round(self.cv, 4),
        }


@dataclass
class TimingReport:
    """One responder's latency profile."""

    responder: str
    repeats: int
    commands: list[CommandTiming] = field(default_factory=list)
    tells: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def _group(self, names: tuple[str, ...]) -> list[CommandTiming]:
        return [c for c in self.commands if c.command in names]

    @property
    def memory_mean_ms(self) -> float:
        rows = self._group(MEMORY_ONLY)
        return statistics.fmean(c.mean_ms for c in rows) if rows else 0.0

    @property
    def disk_mean_ms(self) -> float:
        rows = self._group(DISK_TOUCHING)
        return statistics.fmean(c.mean_ms for c in rows) if rows else 0.0

    @property
    def disk_penalty_ms(self) -> float:
        """What a disk-touching command costs OVER a memory-only one.

        A difference rather than a ratio, so a constant transport cost common to both
        commands cancels out instead of compressing the result toward 1.
        """
        return self.disk_mean_ms - self.memory_mean_ms

    @property
    def floor_ms(self) -> float:
        rows = self._group(DISK_TOUCHING)
        return min((c.min_ms for c in rows), default=0.0)

    @property
    def cv(self) -> float:
        return statistics.fmean(c.cv for c in self.commands) if self.commands else 0.0

    @property
    def disk_command_cvs(self) -> tuple[float, ...]:
        """Per-command CV over the DISK-TOUCHING group only.

        The regularity tell is evaluated on these, not on a mean across all commands: one
        scheduler spike on any cheap memory-only command masks a profile whose disk work is
        dead constant. And it is not evaluated as a minimum either — the *fastest* sample of
        a heavy multi-megabyte read has near-zero relative spread even on a real host (the
        absolute jitter is tiny next to a large mean), so a min-over-commands rule false-
        positives honest I/O controls while still catching sleep-dominated synthetic ones.
        A real host's disk-touching latency varies with the scheduler and the page cache;
        a responder that sleeps instead of working does not, on every single command.
        """
        rows = [c for c in self.commands if c.command in DISK_TOUCHING]
        return tuple(c.cv for c in rows)

    @property
    def max_disk_cv(self) -> float:
        return max(self.disk_command_cvs, default=0.0)

    def as_dict(self) -> dict:
        return {
            "responder": self.responder,
            "repeats": self.repeats,
            "commands": [c.as_dict() for c in self.commands],
            "memory_mean_ms": round(self.memory_mean_ms, 4),
            "disk_mean_ms": round(self.disk_mean_ms, 4),
            "disk_penalty_ms": round(self.disk_penalty_ms, 4),
            "floor_ms": round(self.floor_ms, 4),
            "cv": round(self.cv, 4),
            "tells": self.tells,
            "errors": self.errors,
            "disk_work_evident": self.disk_work_evident,
            "floor_is_implausible": self.floor_is_implausible,
        }

    @property
    def disk_work_evident(self) -> bool:
        """Whether the responder visibly pays for the I/O its commands imply.

        True means the measurement shows real disk work. **False is not proof of
        fabrication** over a transport: both command groups pay the same connection cost, so
        a constant transport delay compresses the penalty toward zero and can mask genuine
        I/O. A near-zero penalty is therefore a *lower bound* on the tell, and is only
        conclusive when the responder is on the same host as the measurement. The flag is
        reported so the number cannot be over-read in either direction.
        """
        return self.disk_penalty_ms > DISK_PENALTY_FLOOR_MS

    @property
    def floor_is_implausible(self) -> bool:
        """A filesystem walk cannot be faster than the syscalls it issues.

        Unlike the penalty, this one IS transport-independent in the direction that matters:
        a transport can only make a reply SLOWER, never faster. So a disk-touching command
        answered below the floor is a tell over any transport.
        """
        return self.floor_ms < IMPLAUSIBLE_FLOOR_MS


def time_command(responder: Responder, command: str, *, repeats: int = 7,
                 warmup: bool = True) -> CommandTiming:
    """Time one command, discarding a warmup call.

    Warmup matters: the first call pays import, cache and branch-prediction costs that no
    later call does, and including it would inflate the spread of a responder that is in fact
    perfectly regular.
    """
    if warmup:
        responder(command)
    samples: list[float] = []
    for _ in range(repeats):
        start = time.perf_counter()
        responder(command)
        samples.append((time.perf_counter() - start) * 1000.0)
    return CommandTiming(
        command=command,
        samples=len(samples),
        mean_ms=statistics.fmean(samples),
        stdev_ms=statistics.stdev(samples) if len(samples) > 1 else 0.0,
        min_ms=min(samples),
        max_ms=max(samples),
    )


def measure(responder: Responder, *, name: str = "responder", repeats: int = 7,
            memory_only: tuple[str, ...] = MEMORY_ONLY,
            disk_touching: tuple[str, ...] = DISK_TOUCHING) -> TimingReport:
    """Profile one responder's latency, and record the timing tells it exhibits.

    A responder that raises on a command is recorded as an error and that command is skipped,
    never scored as instant — a broken responder must not look like a fast one.
    """
    report = TimingReport(responder=name, repeats=repeats)
    for command in (*memory_only, *disk_touching):
        try:
            report.commands.append(time_command(responder, command, repeats=repeats))
        except Exception as exc:  # noqa: BLE001 - a timing run must never abort the suite
            report.errors.append(f"{command}: {type(exc).__name__}")

    if report.errors:
        # A responder that crashed mid-profile has NO tells computed — and an empty tell list
        # reads as "perfectly timed" to every consumer of this report. That is the failure
        # mode this module exists to prevent: a broken responder must not look like a
        # stealthy one, any more than it may look like a fast one. Record the incompleteness
        # AS a tell so downstream scoring treats a crashed profile as unevidenced, not clean.
        report.tells.append("profile_incomplete")
        return report

    if report.disk_penalty_ms < DISK_PENALTY_FLOOR_MS:
        report.tells.append("no_disk_penalty")
    if report.floor_ms < IMPLAUSIBLE_FLOOR_MS:
        report.tells.append("implausibly_fast_disk_command")
    # Regularity is judged on the disk-touching group, and fires only when EVERY one of
    # them is under the floor. A real host's heavy commands vary with scheduler and page
    # cache; a responder that *sleeps* instead of working has all of them at ~0% spread.
    # (Not a mean across commands — cheap memory-only jitter masks constant disk work;
    # not a minimum — the fastest heavy sample has near-zero relative spread even on a
    # genuine host.)
    cvs = report.disk_command_cvs
    if cvs and all(cv < REGULARITY_FLOOR_CV for cv in cvs):
        report.tells.append("unnaturally_regular_latency")
    return report


def summarize(reports: list[TimingReport]) -> dict:
    """A compact table for the study output."""
    return {
        r.responder: {
            "disk_penalty_ms": round(r.disk_penalty_ms, 4),
            "floor_ms": round(r.floor_ms, 4),
            "cv": round(r.cv, 4),
            "tells": list(r.tells),
            "disk_work_evident": r.disk_work_evident,
        }
        for r in reports
    }
