"""Phase 4 / Task 4.4 — closed-loop driver.

WHY THIS EXISTS
---------------
The Task 4.1 replay harness is an **OPEN loop**: the honeypot's response is computed and
scored, but it never changes what the attacker does next. So dwell time and engagement could
only ever be measured as *intent* — and the word **adaptive**, which is the project's central
claim, was not tested at all.

This module closes the loop. A deterministic attacker policy REACTS to the honeypot's
response, so the response acquires consequences:

    attacker command -> honeypot verdict -> deception action -> attacker suspicion
            ^                                                          |
            +------------------ next command (or abandon) -------------+

THE MECHANISM (and why it is not arbitrary)
-------------------------------------------
The attacker's suspicion moves on **coherence**: does the honeypot's action match what a real
system would plausibly do given what the attacker is ACTUALLY doing?

    coherent   : action.elicits_family == the attacker's true behavioural family
    incoherent : otherwise — including every `stall`/`terminate`, which elicit nothing

That single rule is what makes classification accuracy *causal* rather than merely scored: a
correct verdict produces a coherent response and suspicion decays; a wrong verdict produces a
response aimed at the wrong behaviour, the attacker notices, and it leaves early. Suspicion
also rises on repeated identical actions, because a real system varies its output.

WHAT THE ABLATION ISOLATES
--------------------------
Every controller runs the SAME granular classifier; they differ ONLY in how the action is
chosen. So a difference in dwell time is attributable to the **response policy**, not to the
classifier — which is the claim under test. An earlier version had the static arm skip
classification entirely, which silently turned the comparison into "reasoning vs not
reasoning" and made intelligence yield non-comparable.

DETERMINISM
-----------
No RNG anywhere. The attacker's repertoire is its own scripted session, cycled because an
attacker pursuing an objective retries rather than stopping after one command; the update
rule is arithmetic; ties break on sorted keys. Two runs are byte-identical.

THE ATTACKER IS A PLUG-IN (Task 4.14)
-------------------------------------
Everything above describes the DEFAULT attacker, which is a *script-follower*: it cycles a
fixed repertoire and never reads the honeypot's reply. That is the control condition, and it
is why this loop could not previously measure an attacker's *adaptation* — only the honeypot's
effect on a script. `run_session(attacker=...)` now accepts any object implementing
``next_command(history, last_response, objective)``, so Project 3's SLM red-team agent can be
driven over a JSON-over-stdio pipe without this repo gaining an attacker of its own. See
`attacker.py` for the protocol and the boundary. The default path is unchanged, byte for byte.
"""

from __future__ import annotations

import math
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from fractions import Fraction

from ..honeypot.response import ACTIONS_BY_KEY, PolicyPlanner, goal_family
from ..reasoning.granular_engine import classify
from .attacker import AttackerModel, ScriptedAttacker, command_row

# --- attacker dynamics (the gate sanity-checks that the arms separate) ---
DEFAULT_THRESHOLD = 1.0        # suspicion at which the attacker gives up
DEFAULT_RISE = 0.34            # per incoherent turn
DEFAULT_FALL = 0.12            # per coherent turn (the illusion holds, suspicion decays)
DEFAULT_REPEAT = 0.10          # per consecutive repeat of the same action
DEFAULT_MAX_TURNS = 8          # an attacker retries; the scripted repertoire is cycled


# ---------------------------------------------------------------------------
# Records
# ---------------------------------------------------------------------------
@dataclass
class Turn:
    index: int
    command: str
    true_family: str
    verdict: str
    confidence: float
    action: str
    mode: str
    coherent: bool
    suspicion: float
    uncertainty: float
    n_candidates: int
    survivors: int = 0

    def as_dict(self) -> dict:
        return {
            "index": self.index, "command": self.command, "true_family": self.true_family,
            "verdict": self.verdict, "confidence": round(self.confidence, 4),
            "action": self.action, "mode": self.mode, "coherent": self.coherent,
            "suspicion": round(self.suspicion, 4),
            "uncertainty": round(self.uncertainty, 4), "n_candidates": self.n_candidates,
            "survivors": self.survivors,
        }


@dataclass
class ClosedLoopResult:
    session_id: str
    technique_id: str
    controller: str
    coherence: str = "family"
    turns: list[Turn] = field(default_factory=list)
    abandoned: bool = False
    completed: bool = False
    final_suspicion: float = 0.0
    techniques_named: list[str] = field(default_factory=list)
    contradictions: int = 0
    final_survivors: int = 0

    @property
    def dwell_turns(self) -> int:
        return len(self.turns)

    @property
    def initial_uncertainty(self) -> float:
        return self.turns[0].uncertainty if self.turns else 0.0

    @property
    def final_uncertainty(self) -> float:
        return self.turns[-1].uncertainty if self.turns else 0.0

    @property
    def uncertainty_reduction(self) -> float:
        return self.initial_uncertainty - self.final_uncertainty

    @property
    def initial_candidates(self) -> int:
        return self.turns[0].n_candidates if self.turns else 0

    @property
    def candidate_reduction(self) -> int:
        return self.initial_candidates - self.final_survivors

    @property
    def coherent_turns(self) -> int:
        """Turns where the response matched the attacker's actual behaviour."""
        return sum(1 for t in self.turns if t.coherent)

    def as_dict(self) -> dict:
        return {
            "session_id": self.session_id, "technique_id": self.technique_id,
            "controller": self.controller, "dwell_turns": self.dwell_turns,
            "abandoned": self.abandoned, "completed": self.completed,
            "final_suspicion": round(self.final_suspicion, 4),
            "initial_uncertainty": round(self.initial_uncertainty, 4),
            "final_uncertainty": round(self.final_uncertainty, 4),
            "uncertainty_reduction": round(self.uncertainty_reduction, 4),
            "initial_candidates": self.initial_candidates,
            "final_survivors": self.final_survivors,
            "candidate_reduction": self.candidate_reduction,
            "contradictions": self.contradictions,
            "coherent_turns": self.coherent_turns,
            "techniques_named": self.techniques_named,
            "turns": [t.as_dict() for t in self.turns],
        }


@dataclass
class SessionState:
    """Accumulated belief for one attacker session.

    WHY THIS EXISTS
    ---------------
    Classifying each command independently throws away the session. A honeypot sees a
    SEQUENCE of commands pursuing one objective, so its belief should NARROW as evidence
    accumulates — and "does granular reasoning reduce uncertainty over a session?" is close
    to the project's core research question. Without this the uncertainty metric was just the
    entropy of whichever command happened to be last, which measures nothing.

    The accumulation rule is the rough-set one: the surviving hypothesis set is the
    INTERSECTION of the per-observation upper approximations. A command whose upper
    approximation excludes a technique is positive evidence against it.

    The intersection can legitimately become empty (the observations contradict), which is
    itself informative; when it does, the previous non-empty set is retained and the
    contradiction is counted rather than silently collapsing the belief to nothing.
    """

    survivors: set[str] | None = None
    observations: int = 0
    contradictions: int = 0
    initial_entropy: float = 0.0
    current_entropy: float = 0.0

    def update(self, upper: set[str], memberships: dict[str, Fraction]) -> float:
        """Fold one observation in and return the current belief entropy."""
        self.observations += 1
        if upper:
            if self.survivors is None:
                self.survivors = set(upper)
            else:
                narrowed = self.survivors & upper
                if narrowed:
                    self.survivors = narrowed
                else:
                    self.contradictions += 1
        restricted = {t: mu for t, mu in memberships.items()
                      if self.survivors is None or t in self.survivors}
        entropy = _entropy(restricted or memberships)
        self.current_entropy = entropy
        if self.observations == 1:
            self.initial_entropy = entropy
        return entropy

    @property
    def reduction(self) -> float:
        return self.initial_entropy - self.current_entropy


@dataclass
class ControllerResponse:
    """One controller decision. Carries the belief alongside the action."""

    action: str
    mode: str
    verdict: str
    confidence: float
    n_candidates: int
    uncertainty: float = 0.0
    top: str | None = None
    survivors: int = 0


# ---------------------------------------------------------------------------
# Controllers — the honeypot side. Same classifier, different action policy.
# ---------------------------------------------------------------------------
class HoneypotController(ABC):
    """Classifies every observation, then chooses an action. Only the choice varies."""

    name: str = "controller"
    # "family" scores coherence against the observable behavioural family; "tactic" scores it
    # against the objective the controller had to INFER. See `run_session`.
    coherence: str = "family"

    def __init__(self, profiles=None, kg=None, ref=None) -> None:
        self.profiles = profiles
        self.kg = kg
        self.ref = ref
        self.planner = PolicyPlanner(profiles, kg) if profiles is not None else None

    def prepare(self, train_rows: list[dict]) -> None:
        if self.ref is None:
            from ..granular.behavior_table import CONDITION_ATTRS
            from ..reasoning.granular_engine import ReferenceIndex

            self.ref = ReferenceIndex.build(train_rows, CONDITION_ATTRS, "technique_id")

    @abstractmethod
    def choose_action(self, verdict, row: dict,
                      truth: dict | None = None) -> tuple[str, str]:
        """Return (action_key, mode). `truth` is ground truth and is only for oracles."""

    def respond(self, row: dict, command: str, state: SessionState | None = None,
                truth: dict | None = None) -> ControllerResponse:
        v = classify(row, self.ref, self.kg)
        action, mode = self.choose_action(v, row, truth)
        state = state if state is not None else SessionState()
        uncertainty = state.update(set(v.upper), v.memberships)
        return ControllerResponse(
            action=action, mode=mode, verdict=v.verdict, confidence=float(v.confidence),
            n_candidates=len(v.upper), uncertainty=uncertainty,
            top=(v.ranked[0][0] if v.ranked else None),
            survivors=len(state.survivors) if state.survivors is not None else 0,
        )


class StaticController(HoneypotController):
    """One canned action forever — the 'dumb' honeypot. Deliberately unable to react."""

    def __init__(self, action_key: str = "expose_system_inventory", **kw) -> None:
        super().__init__(**kw)
        self.action_key = action_key
        self.name = f"static ({action_key})"

    def choose_action(self, verdict, row, truth=None):
        return self.action_key, "static"


class FixedStallController(HoneypotController):
    """The degenerate policy Task 3.4 had to fix: always stall.

    Kept as an arm on purpose — it is what an 'adaptive' system collapses to if the exploit
    objective is scored on engagement alone, so it must be shown to be bad.
    """

    name = "fixed stall"

    def choose_action(self, verdict, row, truth=None):
        return "stall", "fixed"


class GranularController(HoneypotController):
    """The adaptive honeypot: the granular verdict drives explore/exploit (Task 3.4)."""

    name = "granular adaptive"

    def choose_action(self, verdict, row, truth=None):
        # `truth` is deliberately ignored: the controller only ever sees its own classifier
        # output, which is what makes the tactic-coherence mode a real inference task.
        policy = self.planner.plan(verdict)
        return policy.action.key, policy.mode


class OracleController(HoneypotController):
    """Upper bound: always the action matching the attacker's TRUE behaviour.

    Not a real system — it is handed the ground truth. It exists so the granular controller
    can be placed between the fixed baselines and the ceiling instead of being judged in a
    vacuum.

    In `tactic` coherence the ground truth it receives is the family implied by the TRUE
    technique's ATT&CK tactic. That is the whole point: the honeypot can read the command's
    behavioural family directly, so a family-level oracle is not a ceiling — it is the same
    computation the honeypot can perform. A tactic-level oracle is only reachable by
    classifying the technique correctly.
    """

    name = "oracle (upper bound)"

    def __init__(self, **kw) -> None:
        super().__init__(**kw)
        self._family_to_action = {
            a.elicits_family: a.key for a in ACTIONS_BY_KEY.values() if a.elicits_family
        }

    def choose_action(self, verdict, row, truth=None):
        truth = truth or {}
        if self.coherence == "tactic":
            key = truth.get("goal_family")
        else:
            key = truth.get("family") or row.get("binary_family")
        return self._family_to_action.get(key, "expose_system_inventory"), "oracle"


# ---------------------------------------------------------------------------
# The loop
# ---------------------------------------------------------------------------
def _entropy(memberships: dict[str, Fraction]) -> float:
    """Shannon entropy (bits) of the membership distribution — the uncertainty measure."""
    vals = [float(m) for m in memberships.values() if m > 0]
    total = sum(vals)
    if total <= 0 or len(vals) <= 1:
        return 0.0
    probs = [v / total for v in vals]
    return -sum(p * math.log2(p) for p in probs if p > 0)


def _goal_family_of(kg, technique_id: str | None) -> str | None:
    """The action family implied by a technique's ATT&CK tactic."""
    if kg is None or not technique_id:
        return None
    tactics = kg.tactics(technique_id)
    if not tactics:
        return None
    return goal_family(sorted(tactics)[0])


def run_session(session, controller: HoneypotController, *,
                coherence: str = "family",
                attacker: AttackerModel | None = None,
                render: Callable[[str, str], str] | None = None,
                threshold: float = DEFAULT_THRESHOLD,
                rise: float = DEFAULT_RISE,
                fall: float = DEFAULT_FALL,
                repeat: float = DEFAULT_REPEAT,
                max_turns: int = DEFAULT_MAX_TURNS) -> ClosedLoopResult:
    """Drive one attacker against one controller, with consequences.

    The attacker's repertoire is CYCLED up to `max_turns`. A scripted session averages ~1.6
    commands (the test split is thin per technique), which is too short for suspicion to
    develop at all — the first version ended after one turn for most sessions and the loop
    was inert. An attacker pursuing one objective retries, so cycling is both realistic and
    what makes the dynamics observable.

    THE ATTACKER IS A PLUG-IN (Task 4.14). `attacker` is any object with
    ``next_command(history, last_response, objective)``; the default is the session's own
    repertoire cycled, which is the expression this replaced and therefore reproduces every
    number measured before this parameter existed. Pass an ``StdioAttacker`` to run Project
    3's agent as a separate process — the loop does not care which it is.

    `render` is optional and exists for an adaptive attacker: it maps
    ``(command, action_key)`` to the honeypot's textual reply, which is what a real attacker
    would actually see. The scripted reference ignores replies entirely, so leaving `render`
    unset costs nothing and changes nothing.
    """
    result = ClosedLoopResult(session_id=session.session_id,
                              technique_id=session.technique_id,
                              controller=controller.name,
                              coherence=coherence)
    observations = list(getattr(session, "observations", []) or [])
    if attacker is None:
        attacker = ScriptedAttacker.from_session(session)

    # A scripted session with an empty repertoire has nothing to send — the pre-4.14 early
    # return. An explicit attacker is asked anyway: it may have something to say regardless
    # of what the replay session happens to contain.
    if not observations and isinstance(attacker, ScriptedAttacker):
        return result

    # Under tactic coherence the expected surface is the one serving the TRUE technique's
    # objective — which the honeypot can only reach by classifying correctly.
    true_goal = _goal_family_of(controller.kg, session.technique_id) \
        if coherence == "tactic" else None

    suspicion = 0.0
    previous_action: str | None = None
    named: set[str] = set()
    state = SessionState()
    history: list[str] = []
    last_response = ""

    for i in range(max_turns):
        command = attacker.next_command(history, last_response, session.technique_id)
        if command is None:
            # The attacker gave up of its own accord. That is NOT the same as the honeypot
            # stalling it, but both end the session, and both are recorded as `abandoned`.
            result.abandoned = True
            break

        # A scripted repertoire carries its stored row; anything else is coarsened from the
        # command text. Both paths end at the same attribute representation.
        row = attacker.row_for(command, i) if isinstance(attacker, ScriptedAttacker) else None
        if row is None:
            row = command_row(command)

        truth = {"family": row.get("binary_family"), "goal_family": true_goal}
        resp = controller.respond(row, command, state, truth=truth)
        action = ACTIONS_BY_KEY.get(resp.action)
        true_family = row.get("binary_family")
        expected = true_goal if coherence == "tactic" else true_family
        coherent = bool(action is not None and action.elicits_family is not None
                        and expected is not None and action.elicits_family == expected)

        # update suspicion BEFORE recording, so the recorded value is post-decision
        suspicion += -fall if coherent else rise
        if resp.action == previous_action:
            suspicion += repeat
        suspicion = max(0.0, suspicion)
        previous_action = resp.action

        if resp.top:
            named.add(resp.top)

        result.turns.append(Turn(
            index=i, command=command, true_family=true_family or "?",
            verdict=resp.verdict, confidence=resp.confidence, action=resp.action,
            mode=resp.mode, coherent=coherent, suspicion=suspicion,
            uncertainty=resp.uncertainty, n_candidates=resp.n_candidates,
            survivors=resp.survivors,
        ))

        history.append(command)
        if render is not None:
            last_response = render(command, resp.action)

        if suspicion >= threshold:
            result.abandoned = True
            break

    result.final_suspicion = suspicion
    result.completed = not result.abandoned
    result.techniques_named = sorted(named)
    result.contradictions = state.contradictions
    result.final_survivors = len(state.survivors) if state.survivors is not None else 0
    return result


def run_closed_loop(sessions, controller: HoneypotController, train_rows: list[dict],
                    coherence: str = "family",
                    attacker_factory: Callable[[object], AttackerModel] | None = None,
                    **kwargs) -> dict:
    """Run one controller over every session and aggregate the loop's metrics.

    `attacker_factory` builds a FRESH attacker per session. That matters for an external
    agent: one process shared across sessions would carry the previous attacker's memory into
    the next, which is not the experiment. The default (None) is the scripted reference, which
    is already per-session by construction.
    """
    if coherence not in {"family", "tactic"}:
        raise ValueError("coherence must be 'family' or 'tactic'")
    controller.prepare(train_rows)
    controller.coherence = coherence
    if controller.planner is not None:
        controller.planner.coherence = coherence
    results = [
        run_session(s, controller, coherence=coherence,
                    attacker=(attacker_factory(s) if attacker_factory is not None else None),
                    **kwargs)
        for s in sessions
    ]

    n = len(results)
    if not n:
        return {"controller": controller.name, "sessions": 0, "coherence": coherence}

    def mean(xs):
        return sum(xs) / len(xs) if xs else 0.0

    return {
        "controller": controller.name,
        "coherence": coherence,
        "sessions": n,
        "mean_dwell_turns": mean([r.dwell_turns for r in results]),
        "completion_rate": mean([1.0 if r.completed else 0.0 for r in results]),
        "abandon_rate": mean([1.0 if r.abandoned else 0.0 for r in results]),
        "mean_final_suspicion": mean([r.final_suspicion for r in results]),
        "mean_uncertainty_reduction": mean([r.uncertainty_reduction for r in results]),
        "mean_candidate_reduction": mean([r.candidate_reduction for r in results]),
        "mean_final_survivors": mean([r.final_survivors for r in results]),
        "contradiction_rate": mean([1.0 if r.contradictions else 0.0 for r in results]),
        "mean_coherent_turns": mean([r.coherent_turns for r in results]),
        "coherence_rate": mean([r.coherent_turns / r.dwell_turns if r.dwell_turns else 0.0
                                for r in results]),
        "mean_intelligence_yield": mean([len(r.techniques_named) for r in results]),
        "results": [r.as_dict() for r in results],
    }
