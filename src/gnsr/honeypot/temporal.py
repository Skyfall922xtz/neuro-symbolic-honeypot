"""Temporal intent inference over an attacker session.

WHY THIS EXISTS
---------------
The first version of the live path inferred intent from ONE command: it read the
ATT&CK tactic off the current observation's leading candidate. That is not intent
inference, it is a lookup, and it has two failures.

1. **A single short command is genuinely ambiguous.** `cat /etc/passwd` is
   discovery or credential access depending on what came before and after it.
   Nothing in one command resolves that.
2. **Intent changes.** An attacker runs recon, pivots to credential access, then
   moves laterally. An estimator that weights every command equally answers
   "what has this session been about overall" — which is the wrong question. The
   deception decision needs to know what the attacker is doing *now*.

So the estimator is a recency-weighted posterior over ATT&CK tactics, with an
explicit notion of the current PHASE and how long it has been running.

TWO DECAY CHANNELS, MULTIPLIED WHEN BOTH ARE AVAILABLE
-----------------------------------------------------
    step decay   w = step_decay ** age_in_commands
    time decay   w = time_decay ** (gap_seconds / time_constant)

Step decay alone is right for a replay, where commands arrive as fast as the
simulator can emit them. Time decay is right for a real session, where a command
ten minutes after the previous one is plausibly a new phase even if it is only
the third command. Using both means a burst of fast commands is treated as one
continuous intent, and a long pause weakens the old context — which is what an
analyst does when they read a session log.

WHY DECAY AND NOT A HARD WINDOW
-------------------------------
A fixed window discards evidence abruptly: the command at position W-1 counts
fully and the one at W counts zero. Exponential decay is smooth, has no cliff,
and degrades gracefully when a session is shorter than the window. A short
trailing window is still used, but only for PHASE detection, where a hard
boundary is what you want.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Iterable, Mapping

# A command five steps back keeps 0.72**5 = 0.19 of its weight; ten steps back
# keeps 0.037. Measured against the demo sessions, where phases run 3-6 commands.
DEFAULT_STEP_DECAY = 0.72

# Halve the weight of evidence every five minutes of wall-clock silence.
DEFAULT_TIME_DECAY = 0.5
DEFAULT_TIME_CONSTANT = 300.0

# The trailing window used to decide whether the CURRENT phase has changed.
DEFAULT_WINDOW = 5

# Below this weight an observation no longer contributes meaningfully. With
# step_decay=0.72 that is roughly nine commands of memory.
SUPPORT_FLOOR = 0.05


@dataclass(frozen=True)
class IntentEstimate:
    """The current belief about what the attacker is trying to achieve."""

    tactic: str | None
    confidence: float
    runner_up: str | None
    margin: float
    support: int
    observed: int
    phase_age: int
    transitions: int
    history: tuple[str | None, ...]
    posterior: tuple[tuple[str, float], ...]

    def as_dict(self) -> dict:
        return {
            "tactic": self.tactic,
            "confidence": round(self.confidence, 4),
            "runner_up": self.runner_up,
            "margin": round(self.margin, 4),
            "support": self.support,
            "observed": self.observed,
            "phase_age": self.phase_age,
            "transitions": self.transitions,
            "history": list(self.history),
            "posterior": [[t, round(m, 4)] for t, m in self.posterior],
        }


class TemporalIntent:
    """Recency-weighted tactic posterior with phase tracking.

    ``observe`` takes the per-observation tactic mass (tactic shortname -> mass)
    and returns the updated estimate. The mass is expected to come from the
    classifier's fused membership, projected onto tactics via the knowledge
    graph; this class does no classification of its own.
    """

    def __init__(
        self,
        *,
        step_decay: float = DEFAULT_STEP_DECAY,
        time_decay: float = DEFAULT_TIME_DECAY,
        time_constant: float = DEFAULT_TIME_CONSTANT,
        window: int = DEFAULT_WINDOW,
        support_floor: float = SUPPORT_FLOOR,
    ) -> None:
        if not 0.0 < step_decay <= 1.0:
            raise ValueError("step_decay must be in (0, 1]")
        if not 0.0 < time_decay <= 1.0:
            raise ValueError("time_decay must be in (0, 1]")
        if time_constant <= 0:
            raise ValueError("time_constant must be positive")
        if window < 1:
            raise ValueError("window must be at least 1")

        self.step_decay = step_decay
        self.time_decay = time_decay
        self.time_constant = time_constant
        self.window = window
        self.support_floor = support_floor

        # (normalised mass, timestamp or None, dominant label) per observation.
        # Weights are NOT stored: they are computed lazily against the latest
        # timestamp, because an observation's age grows as the session continues.
        self._entries: list[tuple[dict[str, float], float | None, str | None]] = []
        self._now: float | None = None
        self._phase: str | None = None
        self._phase_age = 0
        self._transitions = 0

    # -- writing ------------------------------------------------------------
    def observe(self, tactic_mass: Mapping[str, float], *, at: float | None = None) -> IntentEstimate:
        """Fold one observation's tactic mass in and return the new estimate.

        ``at`` is a monotonic timestamp in seconds. When omitted, or on the first
        observation, only step decay applies.
        """
        normalised = self._normalise(tactic_mass)
        if at is not None:
            self._now = at if self._now is None else max(self._now, at)
        dominant = self._argmax(normalised)
        self._entries.append((normalised, at, dominant))
        self._update_phase()
        return self.estimate()

    def reset(self) -> None:
        self._entries.clear()
        self._now = None
        self._phase = None
        self._phase_age = 0
        self._transitions = 0

    # -- reading ------------------------------------------------------------
    def estimate(self) -> IntentEstimate:
        posterior = self._posterior()
        ranked = sorted(posterior.items(), key=lambda kv: (-kv[1], kv[0]))
        tactic = ranked[0][0] if ranked else None
        confidence = ranked[0][1] if ranked else 0.0
        runner_up = ranked[1][0] if len(ranked) > 1 else None
        margin = confidence - (ranked[1][1] if len(ranked) > 1 else 0.0)
        return IntentEstimate(
            tactic=tactic,
            confidence=confidence,
            runner_up=runner_up,
            margin=margin,
            support=sum(1 for w in self._weights() if w >= self.support_floor),
            observed=len(self._entries),
            phase_age=self._phase_age,
            transitions=self._transitions,
            history=tuple(dominant for _, _, dominant in self._entries),
            posterior=tuple(ranked),
        )

    def posterior(self) -> dict[str, float]:
        """The current decayed tactic posterior, for display or scoring."""
        return self._posterior()

    def phase(self) -> str | None:
        """The dominant tactic of the trailing window."""
        return self._phase

    # -- internals ----------------------------------------------------------
    @staticmethod
    def _normalise(mass: Mapping[str, float]) -> dict[str, float]:
        positive = {k: float(v) for k, v in mass.items() if v and float(v) > 0.0}
        total = sum(positive.values())
        if total <= 0.0:
            return {}
        return {k: v / total for k, v in positive.items()}

    @staticmethod
    def _argmax(mass: Mapping[str, float]) -> str | None:
        if not mass:
            return None
        return max(mass.items(), key=lambda kv: (kv[1], kv[0]))[0]

    def _weights(self) -> list[float]:
        """Recency weight per observation; the newest is 1.0.

        Step decay ages an observation by how many commands have arrived since it;
        time decay ages it by how long ago it arrived. BOTH are measured against the
        latest timestamp, so the vector is derived lazily rather than stored — storing
        it would mean rewriting every earlier weight on each new arrival. An earlier
        version decayed each observation only by the gap immediately BEFORE it, which
        made a session with evenly spaced commands look like it never aged at all.
        """
        total = len(self._entries)
        weights: list[float] = []
        for index, (_, at, _) in enumerate(self._entries):
            weight = self.step_decay ** (total - 1 - index)
            if at is not None and self._now is not None:
                age_seconds = max(0.0, self._now - at)
                weight *= self.time_decay ** (age_seconds / self.time_constant)
            weights.append(weight)
        return weights

    def weights(self) -> list[float]:
        return self._weights()

    def _posterior(self) -> dict[str, float]:
        mass: dict[str, float] = defaultdict(float)
        total_weight = 0.0
        for (normalised, _, _), weight in zip(self._entries, self._weights()):
            total_weight += weight
            for tactic, value in normalised.items():
                mass[tactic] += value * weight
        if total_weight <= 0.0:
            return {}
        return {tactic: value / total_weight for tactic, value in mass.items()}

    def _update_phase(self) -> None:
        """Recompute the trailing-window phase and age the counter.

        The window is deliberately UNWEIGHTED. The phase answers "what has the attacker
        been doing for the last W commands", so one new command must not be able to flip
        it -- that is the entire point of having a window. An earlier version reused the
        decayed weights here, which let the newest command dominate the window and made
        the phase change on every single command.
        """
        window = self._entries[-self.window:]
        mass: dict[str, float] = defaultdict(float)
        for normalised, _, _ in window:
            for tactic, value in normalised.items():
                mass[tactic] += value
        phase = self._argmax(mass)
        if phase is None:
            return
        if phase == self._phase:
            self._phase_age += 1
        else:
            if self._phase is not None:
                self._transitions += 1
            self._phase = phase
            self._phase_age = 1

    # -- helpers for callers ------------------------------------------------
    def tactic_history(self) -> list[str | None]:
        return [dominant for _, _, dominant in self._entries]




def tactic_mass_from_memberships(
    memberships: Mapping[str, float],
    tactics_of,
) -> dict[str, float]:
    """Project technique memberships onto ATT&CK tactics.

    ``tactics_of(technique_id)`` returns the tactic shortnames for a technique.
    A technique with several tactics contributes its membership to each, so the
    result is a mass function over tactics rather than a partition. That is the
    intended reading: `T1059` really is execution *and* often persistence.
    """
    mass: dict[str, float] = defaultdict(float)
    for technique, membership in memberships.items():
        value = float(membership)
        if value <= 0.0:
            continue
        for tactic in tactics_of(technique) or ():
            mass[tactic] += value
    return dict(mass)


def top_tactics(posterior: Mapping[str, float], limit: int = 3) -> list[tuple[str, float]]:
    """The leading tactics, highest first, for a compact display."""
    return sorted(posterior.items(), key=lambda kv: (-kv[1], kv[0]))[:limit]


def summarise_history(history: Iterable[str | None]) -> list[tuple[str | None, int]]:
    """Run-length encode a tactic history: [('discovery', 3), ('credential-access', 2)]."""
    runs: list[tuple[str | None, int]] = []
    for tactic in history:
        if runs and runs[-1][0] == tactic:
            runs[-1] = (tactic, runs[-1][1] + 1)
        else:
            runs.append((tactic, 1))
    return runs
