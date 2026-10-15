"""Phase 3 / Task 3.4 — adaptive response generation.

This is where the SLM **drives** rather than advises. Classification (Task 3.3) asks "what is
the attacker doing?"; response generation asks "what should the honeypot do about it?" — a
generative policy question the granular layer cannot answer on its own.

The core idea is an explicit **explore / exploit** split, and it is the whole point of having
granular uncertainty in the loop:

* **Uncertain** (ambiguous / unknown verdict) -> **explore**. Choose the deception action that
  is expected to *reduce* the uncertainty most: an action whose elicited behaviour would
  separate the surviving candidates. This is textbook expected information gain (EIG) over the
  granular candidate distribution, and it is what makes the honeypot *adaptive* rather than
  merely deceptive.
* **Certain** (a TTP reached the membership threshold) -> **exploit**. The information gain of
  further probing is ~0, so the objective switches to **engagement**: sustain the attacker's
  attention on the confirmed TTP to maximise dwell time and intelligence yield.

Everything is computed against the SAME candidate distribution the granular layer produced, so
the response is uncertainty-aware by construction rather than by assertion.

Design mirrors Task 3.2: a deterministic `PolicyPlanner` (always available, testable, and the
ablation baseline) plus an optional `SLMPlanner` constrained to the same action set so it
cannot invent a response the honeypot cannot execute.
"""

from __future__ import annotations

import math
from collections import Counter
from dataclasses import dataclass, field, replace

from ..granular.behavior_table import to_decision_row
from ..reasoning.granular_engine import GranularVerdict, KnowledgeGraphView

# ---------------------------------------------------------------------------
# Action catalogue
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class DeceptionAction:
    """One thing a honeypot can actually do.

    `elicits_family` is the behavioural family of command the action is designed to draw out —
    the hook that lets us compute information gain against the granular candidate set.
    `engagement` is a rough weight on how much the action prolongs the session (dwell time).
    """

    key: str
    description: str
    elicits_family: str | None
    engagement: float
    rationale: str


ACTIONS: tuple[DeceptionAction, ...] = (
    DeceptionAction(
        "expose_credential_store",
        "Present a believable credential store (shadow/registry hive)",
        "credential_access", 0.75,
        "Invites credential-access commands, which are highly diagnostic between TTPs.",
    ),
    DeceptionAction(
        "expose_system_inventory",
        "Expose host inventory, users and running services",
        "discovery", 0.70,
        "Discovery is the most common precursor; cheap to serve and keeps the session alive.",
    ),
    DeceptionAction(
        "expose_shell",
        "Offer an interactive shell with plausible history",
        "execution", 0.80,
        "Deepens the illusion of a real foothold and elicits execution-family commands.",
    ),
    DeceptionAction(
        "offer_network_path",
        "Advertise a reachable internal host or egress path",
        "network_transfer", 0.65,
        "Draws transfer/command-and-control behaviour, separating exfiltration TTPs.",
    ),
    DeceptionAction(
        "expose_file_share",
        "Mount a fake document share with realistic files",
        "file_ops", 0.60,
        "Elicits file operations; useful for separating collection-style techniques.",
    ),
    DeceptionAction(
        "present_persistence_hook",
        "Leave a writable service or startup path visible",
        "persistence", 0.85,
        "Persistence attempts are strongly technique-specific and prolong engagement.",
    ),
    DeceptionAction(
        "degrade_defences",
        "Show a disabled or misconfigured security control",
        "defense_evasion", 0.60,
        "Encourages defence-evasion behaviour instead of the attacker leaving.",
    ),
    DeceptionAction(
        "stall",
        "Introduce plausible latency without changing the surface",
        None, 0.45,
        "Buys time and elicits retries, but does not deepen engagement on its own.",
    ),
    DeceptionAction(
        "terminate",
        "Close the session cleanly",
        None, 0.0,
        "Ends engagement. Only chosen when the session is no longer informative.",
    ),
)

ACTIONS_BY_KEY: dict[str, DeceptionAction] = {a.key: a for a in ACTIONS}

# exploit-mode fallback when the confirmed technique has no usable family profile
_DEFAULT_EXPLOIT = "expose_system_inventory"

# `binary_family` distinguishes "shell" from "execution", but the action catalogue has a
# single surface for both -- `expose_shell` elicits "execution". Without this alias a
# `bash -c ...` observation matches no action, so coherence silently fails and the
# planner falls through to the default. Aliasing keeps the shell surface reachable.
FAMILY_ALIASES = {"shell": "execution", "script_construct": "execution"}

# Families that collapse semantically DIFFERENT intents onto one label, so an action chosen
# from the observed family alone can be coherent-but-wrong. Two measured cases:
#   `file_ops`  — `cat README` and `cat /etc/shadow` are the same family;
#   `execution` — `bash -c whoami` and `bash -c 'cat /etc/shadow'` are the same family, and
#                 so are `python3 -c 'print(1)'` and `python3 -c "print(open('/etc/shadow')…)"`.
# Both were measured mis-serving: the engine inferred `Credential Access` and answered with a
# file share or a shell respectively. When the observed family is one of these and it
# disagrees with the inferred goal, the goal decides (see `plan`).
COARSE_FAMILIES = frozenset({"file_ops", "execution"})


def action_family(family: str | None) -> str | None:
    """Map an observed behavioural family onto the action catalogue's vocabulary."""
    if family is None:
        return None
    return FAMILY_ALIASES.get(family, family)


# ATT&CK tactic shortname -> the behavioural family whose commands serve that goal.
# The second, goal-level basis for choosing and validating a deception surface.
TACTIC_FAMILY: dict[str, str] = {
    "credential-access": "credential_access",
    "discovery": "discovery",
    "execution": "execution",
    "persistence": "persistence",
    "privilege-escalation": "execution",
    "defense-evasion": "defense_evasion",
    "defense-impairment": "defense_evasion",
    "stealth": "defense_evasion",
    "exfiltration": "network_transfer",
    "command-and-control": "network_transfer",
    "lateral-movement": "network_transfer",
    "collection": "file_ops",
    "impact": "impact",
    "resource-development": "network_transfer",
    "reconnaissance": "discovery",
    "initial-access": "execution",
}


def goal_family(tactic: str | None) -> str | None:
    """Map an ATT&CK tactic shortname onto the action catalogue's vocabulary."""
    if tactic is None:
        return None
    return TACTIC_FAMILY.get(tactic)


# ---------------------------------------------------------------------------
# Family profiles (from the labelled corpus)
# ---------------------------------------------------------------------------
@dataclass
class FamilyProfiles:
    """P(binary_family | technique), Laplace-smoothed.

    Built from the Atomic Red Team corpus: for each technique, how often its known commands
    fall into each behavioural family. This is what lets us ask "if we expose X, which
    candidates would bite?"
    """

    table: dict[str, dict[str, float]] = field(default_factory=dict)
    families: tuple[str, ...] = ()
    alpha: float = 1.0

    @classmethod
    def build(cls, rows: list[dict], alpha: float = 1.0) -> "FamilyProfiles":
        counts: dict[str, Counter] = {}
        families: set[str] = set()
        for r in rows:
            fam = to_decision_row(r)["binary_family"]
            families.add(fam)
            counts.setdefault(r["technique_id"], Counter())[fam] += 1

        fam_list = tuple(sorted(families))
        n_fam = len(fam_list)
        table: dict[str, dict[str, float]] = {}
        for tech, c in counts.items():
            total = sum(c.values())
            table[tech] = {
                f: (c.get(f, 0) + alpha) / (total + alpha * n_fam) for f in fam_list
            }
        return cls(table=table, families=fam_list, alpha=alpha)

    def likelihood(self, technique: str, family: str) -> float:
        """P(family | technique). Unseen techniques fall back to a flat prior."""
        row = self.table.get(technique)
        if not row:
            return 1.0 / len(self.families) if self.families else 0.0
        return row.get(family, 0.0)

    def dominant_family(self, technique: str) -> str | None:
        row = self.table.get(technique)
        if not row:
            return None
        return max(row, key=lambda f: (row[f], f))


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------
@dataclass
class ScoredAction:
    action: DeceptionAction
    information_gain: float
    elicitation_probability: float
    engagement: float
    score: float

    def as_dict(self) -> dict:
        return {
            "action": self.action.key,
            "description": self.action.description,
            "information_gain": round(self.information_gain, 4),
            "elicitation_probability": round(self.elicitation_probability, 4),
            "engagement": self.engagement,
            "score": round(self.score, 4),
        }


def _entropy(p: list[float]) -> float:
    return -sum(x * math.log2(x) for x in p if x > 0)


def _prior(verdict: GranularVerdict) -> dict[str, float]:
    """Normalise memberships into a probability distribution over candidates."""
    total = sum(verdict.memberships.values(), 0)
    if not total:
        return {}
    return {t: float(mu) / float(total) for t, mu in verdict.memberships.items()}


def expected_information_gain(prior: dict[str, float], family: str,
                              profiles: FamilyProfiles) -> float:
    """Expected reduction in candidate entropy from observing `family`.

    Standard EIG over a binary observation (family seen / not seen):

        EIG = H(p) - [ P(F)·H(p|F) + P(not F)·H(p|not F) ]

    with the posterior proportional to the prior times the per-technique likelihood.
    """
    if not prior or not profiles.families:
        return 0.0

    h_prior = _entropy(list(prior.values()))
    if h_prior == 0.0:
        return 0.0                                   # already certain: nothing to learn

    lik = {t: profiles.likelihood(t, family) for t in prior}
    p_f = sum(prior[t] * lik[t] for t in prior)
    if p_f <= 0.0 or p_f >= 1.0:
        return 0.0                                   # observation is not informative

    post_f = {t: prior[t] * lik[t] / p_f for t in prior}
    post_nf = {t: prior[t] * (1 - lik[t]) / (1 - p_f) for t in prior}

    h_post = p_f * _entropy(list(post_f.values())) + (1 - p_f) * _entropy(list(post_nf.values()))
    return max(0.0, h_prior - h_post)


def score_actions(verdict: GranularVerdict, profiles: FamilyProfiles,
                  mode: str) -> list[ScoredAction]:
    """Score every executable action for the chosen objective.

    **explore** scores by expected information gain — what would teach us the most.

    **exploit** scores by ``engagement x consistency``, where consistency is the probability
    that the *confirmed* technique would exhibit the behaviour the action elicits. Scoring on
    engagement alone was tried first and is wrong: `stall` has a high engagement weight, so
    exploit mode collapsed to always stalling. Leaning into the attacker's own behaviour is
    both more engaging and more diagnostic of intent.
    """
    prior = _prior(verdict)
    confirmed = verdict.top[0] if verdict.top else None
    out: list[ScoredAction] = []
    for action in ACTIONS:
        if action.key == "terminate":
            out.append(ScoredAction(action, 0.0, 0.0, action.engagement, 0.0))
            continue

        if not action.elicits_family or action.elicits_family not in profiles.families:
            gain, p_elicit = 0.0, 0.0
        else:
            gain = expected_information_gain(prior, action.elicits_family, profiles)
            p_elicit = sum(prior[t] * profiles.likelihood(t, action.elicits_family) for t in prior)

        if mode == "explore":
            score = gain
        else:
            if action.elicits_family is None:
                consistency = 0.5                     # neutral: latency contradicts nothing
            elif confirmed is None:
                consistency = p_elicit
            else:
                consistency = profiles.likelihood(confirmed, action.elicits_family)
            score = action.engagement * consistency
        out.append(ScoredAction(action, gain, p_elicit, action.engagement, score))
    out.sort(key=lambda s: (-s.score, -s.information_gain, s.action.key))
    return out


# ---------------------------------------------------------------------------
# Policy
# ---------------------------------------------------------------------------
@dataclass
class ResponsePolicy:
    action: DeceptionAction
    mode: str                                   # "explore" | "exploit"
    expected_information_gain: float
    rationale: str
    alternatives: list[ScoredAction] = field(default_factory=list)
    uncertainty: dict = field(default_factory=dict)
    intelligence: dict = field(default_factory=dict)
    # WHO actually decided this turn, and — when the model was configured but its choice was
    # not used — WHY not. Round 6: `SLMPlanner` used to fall back to the policy silently, so
    # a rig running the SLM planner published the POLICY's decisions under the model's name.
    # The decider is now a property of the decision, not of the engine's configuration.
    decided_by: str = "policy"                  # "policy" | "slm"
    fallback_reason: str | None = None

    def as_dict(self) -> dict:
        return {
            "action": self.action.key,
            "description": self.action.description,
            "mode": self.mode,
            "expected_information_gain": round(self.expected_information_gain, 4),
            "rationale": self.rationale,
            "uncertainty": self.uncertainty,
            "intelligence": self.intelligence,
            "decided_by": self.decided_by,
            "fallback_reason": self.fallback_reason,
            "alternatives": [s.as_dict() for s in self.alternatives[:4]],
        }


class PolicyPlanner:
    """Deterministic response planner. No model required.

    Doubles as the ablation baseline: "static/dumb" response can be modelled as always
    returning the same action, and "granular-aware" is this planner.
    """

    name = "policy"

    def __init__(self, profiles: FamilyProfiles, kg: KnowledgeGraphView | None = None,
                 min_gain: float = 0.05, coherence: str = "family") -> None:
        if coherence not in {"family", "tactic"}:
            raise ValueError("coherence must be 'family' or 'tactic'")
        self.profiles = profiles
        self.kg = kg
        self.min_gain = min_gain
        self.coherence = coherence

    def plan(self, verdict: GranularVerdict,
             session_features: dict | None = None,
             *, observed: GranularVerdict | None = None) -> ResponsePolicy:
        """Choose a deception action.

        ``verdict`` supplies the OBJECTIVE (its candidate distribution drives expected
        information gain). ``observed`` supplies the CONSTRAINT — the behaviour in front of
        the honeypot right now. They are separate on purpose: the live path accumulates
        belief across a session, and the accumulated leading hypothesis lags badly on a
        short command (`secretsdump` was constrained against a stale `T1070.004 File
        Deletion` reading and answered with a defence-evasion surface). When ``observed``
        is omitted the two coincide, which is what the closed-loop harness wants.
        """
        reference = observed if observed is not None else verdict
        certain = verdict.verdict == "certain"
        mode = "exploit" if certain else "explore"

        scored_all = score_actions(verdict, self.profiles, mode)
        observed_family = action_family((reference.vector or {}).get("binary_family"))
        goal = self._goal_family(reference)
        if self.coherence == "tactic":
            # GOAL-ONLY constraint. The controller must serve the objective it INFERRED from
            # its classifier output, not the behaviour it can read straight off the raw
            # command. This is the difference between a task that measures inference and one
            # that measures a lookup: `binary_family` is a pure function of the command text,
            # so constraining on it lets any controller saturate the coherence metric without
            # classifying anything.
            preferred = {goal} if goal else set()
        else:
            # The live path's rule: a surface is coherent if it is plausible for either the
            # observed behaviour or the inferred goal.
            preferred = {f for f in (observed_family, goal) if f}
        eligible = [s for s in scored_all if s.action.elicits_family in preferred]
        # COHERENCE IS A CONSTRAINT; information gain is the OBJECTIVE. Ranking every action
        # and hoping the top scorer happened to be coherent produced incoherent replies
        # (measured live: `mimikatz` was answered with a file share), and by the Task 4.4
        # suspicion model an incoherent reply is one the attacker notices. So the candidate
        # set is narrowed to the surfaces plausible for this behaviour, and only then ranked.
        scored = eligible or scored_all

        # A COARSE observed family must not outrank the inferred objective. `file_ops`
        # covers `cat README` and `cat /etc/shadow` alike, and `execution` covers
        # `bash -c whoami` and `bash -c 'cat /etc/shadow'` — the Task 2.1 coarsening blind
        # spots — so ranking purely on information gain answered credential theft with a FILE
        # SHARE or a SHELL while the engine had already inferred `Credential Access`
        # (measured: scripts/diag_deception_visibility.py). Both bases are "coherent" by the
        # predicate in `is_coherent`, so the predicate was never the bug; the RANKING was.
        #
        # SCOPE: this fires ONLY when the caller passes a CURRENT observation. The rule exists
        # because the LIVE path hands the planner an observation the accumulated belief can
        # contradict; when `observed` is omitted the caller has deliberately chosen to let the
        # two coincide (the closed-loop harness documents exactly that). Letting it fire there
        # was measured to move the published closed-loop dwell from 5.57 to 4.72 turns, which
        # would have silently rewritten a headline number. `observed` is the opt-in.
        current_observation = observed is not None
        goal_ranked: list[ScoredAction] = []
        if (current_observation and goal and observed_family and observed_family != goal
                and observed_family in COARSE_FAMILIES):
            goal_ranked = [s for s in scored if s.action.elicits_family == goal]

        if mode == "explore":
            ranked = goal_ranked or scored
            if eligible:
                chosen = ranked[0]
                why = (f"Uncertain ({verdict.verdict}); chose the coherent action with the "
                       f"highest expected information gain ({chosen.information_gain:.3f} bits) "
                       f"to separate {len(verdict.upper)} surviving candidates.")
                if goal_ranked:
                    why = (f"Uncertain ({verdict.verdict}); the observed behaviour is the "
                           f"coarse family '{observed_family}', which does not distinguish "
                           f"intent, so the INFERRED GOAL ('{goal}') selected the surface and "
                           f"information gain ranked within it "
                           f"({chosen.information_gain:.3f} bits).")
            else:
                # No surface matches the observed behaviour or the inferred goal, so any
                # deception would read as fake. Stall rather than serve an incoherent one.
                chosen = next(s for s in scored_all if s.action.key == "stall")
                why = ("No deception matches the observed behaviour or the inferred goal; "
                       "stalling instead of serving an incoherent surface.")
        elif goal_ranked:
            # EXPLOIT mode, but the accumulated hypothesis has converged on a technique whose
            # corpus family is COARSE, so leaning into it serves a surface for a STALE
            # reading rather than for what the attacker just did. Measured live: a session
            # converged on T1059.004 (from earlier shell constructs) and then answered every
            # `cat /etc/shadow` with a file share, even though the CURRENT observation said
            # T1003.008 Credential Access with membership 0.75. The `observed` verdict exists
            # precisely to stop that (see the docstring), and exploit mode was not using it.
            chosen = goal_ranked[0]
            why = (f"{verdict.top[0]} is confirmed, but its corpus family is the coarse "
                   f"'{observed_family}', so leaning into it would serve a surface for a "
                   f"stale reading; the CURRENT observation's goal ('{goal}') selected the "
                   f"surface instead.")
        else:
            top = verdict.top[0] if verdict.top else None
            fam = self.profiles.dominant_family(top) if top else None
            pick = next((s for s in scored if s.action.elicits_family == fam), None)
            if pick is None:
                # The confirmed technique's corpus family may not be one the catalogue
                # can serve (T1059.004's dominant family is "shell", and no action elicits
                # it). Fall back to the behaviour actually observed, then to the implied
                # goal, before giving up -- so exploit mode still answers coherently
                # instead of defaulting blindly.
                pick = next(
                    (s for s in scored
                     if s.action.elicits_family == observed_family),
                    None,
                )
            if pick is None:
                pick = next((s for s in scored if s.action.elicits_family == goal), None)
            if pick is None:
                pick = next(s for s in scored if s.action.key == _DEFAULT_EXPLOIT)
            chosen = pick
            why = (f"{top} is confirmed (membership {float(verdict.confidence):.3f}); further "
                   f"probing has ~0 information gain, so the objective switches to engagement "
                   f"and the honeypot leans into the attacker's own dominant behaviour "
                   f"({fam}).")

        return ResponsePolicy(
            action=chosen.action,
            mode=mode,
            expected_information_gain=chosen.information_gain,
            rationale=why,
            alternatives=scored_all,
            uncertainty={
                "verdict": verdict.verdict,
                "confidence": float(verdict.confidence),
                "support": verdict.support,
                "upper": len(verdict.upper),
                "boundary": len(verdict.boundary),
                "cross_goal": verdict.cross_goal,
            },
            intelligence=self._intelligence(verdict),
        )

    def _goal_family(self, verdict: GranularVerdict) -> str | None:
        """The family implied by the leading candidate's ATT&CK tactic.

        Read from the top candidate rather than the summed tactic mass: the mass
        aggregates every candidate, so a wide candidate set drowns the leading hypothesis.
        """
        if self.kg is None or not verdict.top:
            return None
        tactics = self.kg.tactics(verdict.top[0])
        if not tactics:
            return None
        leading = max(tactics, key=lambda t: (verdict.tactics.get(t, 0), t))
        return goal_family(leading)

    def _intelligence(self, verdict: GranularVerdict) -> dict:
        """The defender-facing product: what we believe and what can be done about it."""
        if self.kg is None:
            return {}
        ranked = verdict.ranked[:5]
        mitigations: set[str] = set()
        for t in (verdict.lower or ([verdict.top[0]] if verdict.top else [])):
            mitigations.update(self.kg.mitigations(t))
        return {
            "techniques": [
                {"technique_id": t, "name": self.kg.name(t), "membership": round(float(mu), 4)}
                for t, mu in ranked
            ],
            "tactics": {self.kg.tactic_label(k): round(float(v), 4)
                        for k, v in sorted(verdict.tactics.items(), key=lambda kv: -kv[1])},
            "recommended_mitigations": sorted(mitigations),
            "cross_goal": verdict.cross_goal,
        }


# ---------------------------------------------------------------------------
# Optional SLM planner
# ---------------------------------------------------------------------------
_SLM_SYSTEM = (
    "You are a deception controller for a honeypot. You are given the observed attacker "
    "behaviour, a ranked candidate set of MITRE ATT&CK techniques with uncertainty, and a "
    "fixed menu of deception actions. Choose the single best action. Reply with JSON ONLY: "
    '{"action":"<key>","rationale":"short reason"}. The action MUST be one of the supplied '
    "keys — never invent one."
)


def build_slm_prompt(verdict: GranularVerdict, kg: KnowledgeGraphView | None,
                     session_features: dict | None = None) -> str:
    lines = []
    if session_features:
        lines.append(f"Session: {session_features.get('n_commands')} commands, "
                     f"families {', '.join(session_features.get('distinct_families', []))}")
    lines.append(f"Granular verdict: {verdict.verdict} "
                 f"(confidence {float(verdict.confidence):.3f}, "
                 f"{len(verdict.upper)} candidates, boundary {len(verdict.boundary)})")
    lines.append("Candidates (technique, membership):")
    for t, mu in verdict.ranked[:8]:
        nm = kg.name(t) if kg else None
        lines.append(f"  - {t} {nm or ''} ({float(mu):.3f})")
    # The OBJECTIVE the model is being asked to serve, stated rather than left implicit.
    # Round 6: without this the model was asked to "best serve the current objective"
    # without ever being told what the objective was or which tactic the box had inferred,
    # and it collapsed to one action regardless of the observation.
    if kg is not None and verdict.top:
        tactics = kg.tactics(verdict.top[0])
        if tactics:
            leading = max(tactics, key=lambda t: (verdict.tactics.get(t, 0), t))
            lines.append(f"Inferred tactic: {leading}")
    if verdict.verdict == "certain":
        lines.append("Objective: EXPLOIT — the intent is settled, choose the surface that "
                     "best engages the attacker's confirmed behaviour.")
    else:
        lines.append("Objective: EXPLORE — the belief is still uncertain, choose the "
                     "surface that would most reduce it (the one that best separates the "
                     "surviving candidates above).")
    lines.append("Available actions:")
    for a in ACTIONS:
        lines.append(f"  - {a.key}: {a.description}")
    return "\n".join(lines)


class SLMPlanner:
    """Drives response selection with the SLM, constrained to the action catalogue.

    Unlike the Task 3.3 ranking role (advisory), here the model genuinely chooses. It is
    still bounded: an action key outside the catalogue is rejected, exactly as an invented
    technique id is rejected during classification.
    """

    def __init__(self, reasoner, profiles: FamilyProfiles,
                 kg: KnowledgeGraphView | None = None, min_gain: float = 0.05) -> None:
        self.reasoner = reasoner
        self.fallback = PolicyPlanner(profiles, kg, min_gain)
        self.profiles = profiles
        self.kg = kg
        self.name = f"slm+{getattr(reasoner, 'name', 'reasoner')}"

    def is_available(self) -> bool:
        return self.reasoner.is_available()

    def plan(self, verdict: GranularVerdict,
             session_features: dict | None = None,
             *, observed: GranularVerdict | None = None) -> ResponsePolicy:
        """The model chooses; the policy supplies the bounds, the mode and the fallback.

        `observed` is forwarded to the policy for the same reason the live path passes it:
        the accumulated belief lags on a short command, so the CONSTRAINT has to come from
        the behaviour in front of the honeypot, not from the session's running hypothesis.

        EVERY fallback is now NAMED. The policy's decision is returned unchanged except for
        `fallback_reason`, so the turn is published as what it is — a policy decision — and
        a silent fallback can never again masquerade as a model decision. The reasons:

        * `no_proposals`      — the model named nothing usable (empty, unparsable, or an
                                empty ranking). The common case for a weak model.
        * `out_of_catalogue`  — the model named an action that does not exist. The same
                                hallucination gate `propose` applies to technique ids.
        * `error:<Type>`      — the call raised: a dead server, or the reasoner's own
                                timeout. That timeout is what bounds a hung model — the
                                planner never waits longer than one model call.

        The choice is accepted on the NAME, not on the model's self-reported confidence. A
        small model routinely answers correctly with `confidence: 0.0` (measured live:
        `expose_credential_store` for `cat /etc/shadow`), and gating on the number threw the
        right answer away and silently fell back to the policy.
        """
        base = self.fallback.plan(verdict, session_features, observed=observed)
        prompt = build_slm_prompt(verdict, self.kg, session_features)
        keys = [a.key for a in ACTIONS]
        # `choose` — NOT `propose`. The two are different jobs with different system
        # prompts (Task 5.5). `propose` wraps its argument as an ATT&CK command and asks
        # for technique ids; sending this prompt through it made the model answer an
        # ATT&CK question, so every action came back at confidence 0 and the planner
        # silently returned the POLICY's decision while the rig claimed an SLM planner was
        # driving. Reasoners that predate `choose` still work via the `propose` fallback.
        try:
            chooser = getattr(self.reasoner, "choose", None)
            if callable(chooser):
                proposals = chooser(prompt, keys, {"technique_names": {}})
            else:
                proposals = self.reasoner.propose(prompt, keys, {"technique_names": {}})
        except Exception as exc:                            # noqa: BLE001
            return replace(base, fallback_reason=f"error:{type(exc).__name__}")

        named = [p for p in proposals if p.technique_id]
        best = next((p for p in named if p.technique_id in ACTIONS_BY_KEY), None)
        if best is None:
            return replace(base, fallback_reason=(
                "out_of_catalogue" if named else "no_proposals"))

        chosen_key = best.technique_id
        action = ACTIONS_BY_KEY[chosen_key]
        scored = {s.action.key: s for s in base.alternatives}
        agrees = chosen_key == base.action.key
        return ResponsePolicy(
            action=action,
            mode=base.mode,
            expected_information_gain=scored[chosen_key].information_gain,
            rationale=(f"SLM chose '{chosen_key}' "
                       f"({'agrees with' if agrees else 'overrides'} the policy's "
                       f"'{base.action.key}'). Policy rationale: {base.rationale}"),
            alternatives=base.alternatives,
            uncertainty={**base.uncertainty, "planner": "slm",
                         "slm_chose": chosen_key, "policy_would": base.action.key,
                         "slm_agreed": agrees,
                         "slm_confidence": round(float(best.confidence), 4)},
            intelligence=base.intelligence,
            decided_by="slm",
        )
