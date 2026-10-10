"""Phase 3 / Task 3.3 — granular + knowledge-graph reasoning.

This is where the three layers meet. Given one observed command:

1. **Granular layer** — find the behavioural granules it resembles and turn their
   decision profiles into a *soft* rough membership for every candidate TTP.
2. **Knowledge graph** — resolve those candidates to ATT&CK tactics, mitigations and
   parent techniques so the verdict carries symbolic evidence, not just a number.
3. **Reasoner** — hand the candidate set to the SLM (or the stub) for a final ranking.

Why "nearest granule" and not exact lookup
------------------------------------------
Phase 2 granules are equivalence classes under **exact** attribute equality. A live
command whose 9-attribute vector never appears in the Atomic Red Team corpus would match
*no* granule and yield **zero candidates** — the pipeline would be silent exactly when it
matters. So instead of exact indiscernibility we use a **weighted attribute agreement**,
which is the fuzzy generalisation of the same idea:

    sim(x, g) = sum(w_a for a where x[a] == key(g)[a]) / sum(w_a)

Attribute weights come from the Task 2.4 drop-one significance (how much gamma is lost if
that attribute is removed), so the similarity is driven by the attributes the data says
actually discriminate.

The membership degree is the **max-product composition** of the fuzzy indiscernibility
relation with the granule's rough membership — the standard fuzzy-rough *possibility*:

    mu(t) = max over g of [ sim(x, g) * (n_t(g) / |g|) ]

A candidate scores high only when some granule is BOTH similar to the observation AND
mostly made of that technique. Averaging over the whole neighbourhood was tried first and
rejected: with 344 possible techniques the mass spreads thin (top mu ~0.3 for everything),
which reports "ambiguous" for every command and therefore discriminates nothing. Max-product
is both the textbook composition and the more honest reading — the strongest single piece of
evidence, not a consensus of weak ones. The similarity-weighted average is still computed and
reported as `consensus` so the two views can be compared.

All arithmetic is exact ``Fraction`` so thresholds are not float-fragile.
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from fractions import Fraction
from pathlib import Path

from ..granular.behavior_table import CONDITION_ATTRS
from ..granular.granules import Granule, build_granules
from ..granular.rough_sets import significance

# defaults -------------------------------------------------------------------
DEFAULT_TOP_K = 12              # granules considered per observation
DEFAULT_SIM_FLOOR = Fraction(1, 2)      # ignore granules agreeing on <50% of weight
DEFAULT_CERTAIN = Fraction(9, 10)       # mu >= this => a "certain" (lower-approx) TTP
DEFAULT_MIN_GRANULE_SIZE = 2            # singleton granules are fingerprints, not concepts
MIN_WEIGHT = Fraction(1, 1000)          # floor so no attribute is ever weightless


# ---------------------------------------------------------------------------
# Knowledge graph view
# ---------------------------------------------------------------------------
@dataclass
class KnowledgeGraphView:
    """A read-only view over the Task 1.1 ATT&CK artifacts.

    Deliberately artifact-backed rather than Neo4j-backed: it keeps the reasoning layer
    testable with no database running, and the artifacts are the committed evidence.
    """

    technique_names: dict[str, str] = field(default_factory=dict)
    tactic_names: dict[str, str] = field(default_factory=dict)
    technique_tactics: dict[str, set[str]] = field(default_factory=dict)
    technique_mitigations: dict[str, list[str]] = field(default_factory=dict)
    mitigation_names: dict[str, str] = field(default_factory=dict)
    technique_software: dict[str, list[str]] = field(default_factory=dict)
    subtechnique_parent: dict[str, str] = field(default_factory=dict)

    # -- loading ------------------------------------------------------------
    @classmethod
    def load(cls, processed_dir: Path) -> "KnowledgeGraphView":
        entities = json.loads(
            (processed_dir / "attack_entities.json").read_text(encoding="utf-8")
        )
        edges = json.loads(
            (processed_dir / "attack_edges.json").read_text(encoding="utf-8")
        )

        kg = cls()
        kg.technique_names = {t["attack_id"]: t["name"] for t in entities["techniques"]}
        kg.tactic_names = {t["shortname"]: t["name"] for t in entities["tactics"]}
        kg.mitigation_names = {m["attack_id"]: m["name"] for m in entities["mitigations"]}

        tac: dict[str, set[str]] = defaultdict(set)
        for e in edges.get("technique_tactic", []):
            tac[e["technique_id"]].add(e["tactic_shortname"])
        kg.technique_tactics = dict(tac)

        mit: dict[str, list[str]] = defaultdict(list)
        for e in edges.get("technique_mitigation", []):
            mit[e["technique_id"]].append(e["mitigation_id"])
        kg.technique_mitigations = {k: sorted(set(v)) for k, v in mit.items()}

        sw: dict[str, list[str]] = defaultdict(list)
        for e in edges.get("software_technique", []):
            sw[e["technique_id"]].append(e["software_id"])
        kg.technique_software = {k: sorted(set(v)) for k, v in sw.items()}

        kg.subtechnique_parent = {
            e["subtechnique_id"]: e["technique_id"]
            for e in edges.get("subtechnique_of", [])
        }
        return kg

    # -- queries ------------------------------------------------------------
    def name(self, technique_id: str) -> str | None:
        return self.technique_names.get(technique_id)

    def tactics(self, technique_id: str) -> set[str]:
        return set(self.technique_tactics.get(technique_id, set()))

    def tactic_label(self, shortname: str) -> str:
        return self.tactic_names.get(shortname, shortname)

    def mitigations(self, technique_id: str) -> list[str]:
        return list(self.technique_mitigations.get(technique_id, []))

    def parent(self, technique_id: str) -> str | None:
        return self.subtechnique_parent.get(technique_id)

    def technique_family(self, technique_id: str) -> list[str]:
        """The technique plus its parent, so a sub-technique verdict is still legible."""
        out = [technique_id]
        p = self.parent(technique_id)
        if p:
            out.append(p)
        return out


# ---------------------------------------------------------------------------
# Reference index (granules + attribute weights)
# ---------------------------------------------------------------------------
@dataclass
class ReferenceIndex:
    """Granules over the labelled decision table plus the attribute weighting."""

    rows: list[dict]
    attrs: list[str]
    decision: str
    weights: dict[str, Fraction]
    granules: list[Granule]
    _keys: list[dict] = field(default_factory=list, repr=False)

    @classmethod
    def build(cls, rows: list[dict], attrs: list[str] | None = None,
              decision: str = "technique_id",
              weights: dict[str, Fraction] | None = None) -> "ReferenceIndex":
        attrs = list(attrs or CONDITION_ATTRS)
        if weights is None:
            weights = attribute_weights(rows, attrs, decision)
        granules = build_granules(rows, attrs, decision)
        keys = [{a: rows[g.members[0]][a] for a in attrs} for g in granules]
        return cls(rows=rows, attrs=attrs, decision=decision,
                   weights=weights, granules=granules, _keys=keys)

    # -- helpers ------------------------------------------------------------
    @property
    def total_weight(self) -> Fraction:
        return sum(self.weights.values(), Fraction(0))

    def key_of(self, index: int) -> dict:
        return self._keys[index]

    def similarity(self, vec: dict, granule_index: int) -> Fraction:
        """Weighted attribute agreement in [0, 1], exact."""
        key = self._keys[granule_index]
        matched = sum(
            (w for a, w in self.weights.items() if vec.get(a) == key.get(a)),
            Fraction(0),
        )
        total = self.total_weight
        return matched / total if total > 0 else Fraction(0)

    def similarity_against(self, vec: dict, key: dict) -> Fraction:
        matched = sum(
            (w for a, w in self.weights.items() if vec.get(a) == key.get(a)),
            Fraction(0),
        )
        total = self.total_weight
        return matched / total if total > 0 else Fraction(0)


def attribute_weights(rows: list[dict], attrs: list[str], decision: str) -> dict[str, Fraction]:
    """Attribute weights from drop-one gamma loss, floored so nothing is weightless.

    Uniform weighting would treat ``has_path`` as informative as ``binary_family``.
    Using the Task 2.4 significance means the similarity follows the data.
    """
    try:
        sig = significance(rows, attrs, decision)
    except Exception:                                    # pragma: no cover - safety net
        sig = {}
    weights = {}
    for a in attrs:
        w = sig.get(a, Fraction(0))
        weights[a] = w if w and w > 0 else MIN_WEIGHT
    return weights


# ---------------------------------------------------------------------------
# Verdict
# ---------------------------------------------------------------------------
@dataclass
class GranularVerdict:
    """The granular layer's answer for one observation."""

    command: str
    vector: dict
    memberships: dict[str, Fraction]              # technique_id -> possibility mu
    verdict: str                                   # certain | ambiguous | unknown
    consensus: dict[str, Fraction] = field(default_factory=dict)
    matched_granules: list[dict] = field(default_factory=list)
    tactics: dict[str, Fraction] = field(default_factory=dict)
    cross_goal: bool = False
    origin: dict[str, int] = field(default_factory=dict)   # technique -> granule size

    # -- derived sets -------------------------------------------------------
    @property
    def ranked(self) -> list[tuple[str, Fraction]]:
        return sorted(self.memberships.items(), key=lambda kv: (-kv[1], kv[0]))

    @property
    def upper(self) -> list[str]:
        """Possible TTPs: everything with non-zero possibility."""
        return [t for t, mu in self.ranked if mu > 0]

    @property
    def lower(self) -> list[str]:
        """Certain TTPs: possibility at or above the certainty threshold."""
        return [t for t, mu in self.ranked if mu >= DEFAULT_CERTAIN]

    @property
    def boundary(self) -> list[str]:
        return [t for t in self.upper if t not in set(self.lower)]

    @property
    def top(self) -> tuple[str, Fraction] | None:
        r = self.ranked
        return r[0] if r else None

    @property
    def confidence(self) -> Fraction:
        t = self.top
        return t[1] if t else Fraction(0)

    @property
    def support(self) -> int:
        """Size of the granule that produced the top membership.

        A high membership backed by a 2-record granule is much weaker evidence than the
        same membership backed by a 200-record granule, so this is reported alongside mu.
        """
        t = self.top
        return self.origin.get(t[0], 0) if t else 0

    def as_dict(self) -> dict:
        return {
            "command": self.command,
            "verdict": self.verdict,
            "confidence": float(self.confidence),
            "support": self.support,
            "upper": self.upper,
            "lower": self.lower,
            "boundary": self.boundary,
            "cross_goal": self.cross_goal,
            "memberships": {t: str(mu) for t, mu in self.ranked},
            "consensus": {t: float(v) for t, v in
                          sorted(self.consensus.items(), key=lambda kv: -kv[1])[:10]},
            "tactics": {k: float(v) for k, v in sorted(self.tactics.items(), key=lambda kv: -kv[1])},
            "matched_granules": self.matched_granules,
        }


def score_granules(vector: dict, ref: ReferenceIndex,
                   min_granule_size: int = DEFAULT_MIN_GRANULE_SIZE) -> list[tuple[Fraction, int]]:
    """Every eligible granule ranked by similarity to `vector`.

    Split out from `classify` so a sensitivity sweep can score a vector ONCE and then
    re-threshold it, instead of recomputing all similarities per threshold.
    """
    scored: list[tuple[Fraction, int]] = []
    for i in range(len(ref.granules)):
        if ref.granules[i].size < min_granule_size:
            continue
        s = ref.similarity(vector, i)
        if s > 0:
            scored.append((s, i))
    # deterministic: similarity desc, then larger granule, then first member index
    scored.sort(key=lambda si: (-si[0], -ref.granules[si[1]].size, ref.granules[si[1]].members[0]))
    return scored


def verdict_from_scores(vector: dict, scored: list[tuple[Fraction, int]], ref: ReferenceIndex,
                        kg: KnowledgeGraphView | None = None,
                        top_k: int = DEFAULT_TOP_K,
                        sim_floor: Fraction = DEFAULT_SIM_FLOOR,
                        certain: Fraction = DEFAULT_CERTAIN) -> GranularVerdict:
    """Build a verdict from pre-computed granule similarities."""
    selected = [(s, i) for s, i in scored if s >= sim_floor][:top_k]

    # possibility = max-product composition; consensus = similarity-weighted average
    poss: dict[str, Fraction] = {}
    origin: dict[str, int] = {}                     # technique -> granule index that won
    num: dict[str, Fraction] = defaultdict(Fraction)
    den = Fraction(0)
    for s, i in selected:
        g = ref.granules[i]
        den += s
        for t, n in g.decision_profile.items():
            mu = s * Fraction(n, g.size)
            if mu > poss.get(t, Fraction(0)):
                poss[t] = mu
                origin[t] = i
            num[t] += s * Fraction(n, g.size)
    consensus = {t: v / den for t, v in num.items()} if den > 0 else {}

    matched = [
        {
            "granule": i,
            "similarity": float(s),
            "size": ref.granules[i].size,
            "purity": round(ref.granules[i].purity, 4),
            "key": ref.key_of(i),
            "candidates": ref.granules[i].candidates,
        }
        for s, i in selected
    ]

    if not poss:
        return GranularVerdict(command=vector.get("command", ""), vector=vector,
                               memberships={}, verdict="unknown",
                               matched_granules=matched)

    lower = [t for t, mu in poss.items() if mu >= certain]
    verdict = "certain" if lower else "ambiguous"

    tactics: dict[str, Fraction] = defaultdict(Fraction)
    if kg is not None:
        for t, mu in poss.items():
            for tac in kg.tactics(t):
                tactics[tac] += mu

    return GranularVerdict(
        command=vector.get("command", ""),
        vector=vector,
        memberships=poss,
        verdict=verdict,
        consensus=consensus,
        matched_granules=matched,
        tactics=dict(tactics),
        cross_goal=verdict == "ambiguous" and len(tactics) > 1,
        origin={t: ref.granules[i].size for t, i in origin.items()},
    )


def verdict_from_memberships(
    memberships: dict[str, Fraction],
    *,
    command: str = "",
    vector: dict | None = None,
    kg: KnowledgeGraphView | None = None,
    matched_granules: list[dict] | None = None,
    consensus: dict[str, Fraction] | None = None,
    label: str | None = None,
    certain: Fraction = DEFAULT_CERTAIN,
) -> GranularVerdict:
    """Build a verdict from an arbitrary membership function.

    ``classify`` derives memberships from the granule partition. The live honeypot
    path instead substitutes a score that has been **fused with the semantic arm**
    and then **accumulated across the session** — neither of which is a granule
    possibility. Everything downstream (the planner, the tactic mass, the ranking)
    reads only this dataclass, so routing those scores back through one constructor
    keeps a single verdict type across the pipeline instead of a parallel one.

    ``label`` overrides the certain/ambiguous derivation. The live path supplies it
    from the collapsed survivor set — a rough-set convergence test — rather than
    from the fixed membership threshold, because a single command is genuinely
    ambiguous and only a session can converge.
    """
    memberships = {t: mu for t, mu in memberships.items() if mu > 0}
    if not memberships:
        return GranularVerdict(
            command=command, vector=vector or {}, memberships={}, verdict="unknown",
            matched_granules=matched_granules or [],
        )
    if label is None:
        label = ("certain" if any(mu >= certain for mu in memberships.values())
                 else "ambiguous")

    tactics: dict[str, Fraction] = defaultdict(Fraction)
    if kg is not None:
        for t, mu in memberships.items():
            for tac in kg.tactics(t):
                tactics[tac] += mu

    origin: dict[str, int] = {}
    for granule in matched_granules or []:
        for t in granule.get("candidates", []):
            origin.setdefault(t, int(granule.get("size", 0)))

    return GranularVerdict(
        command=command,
        vector=vector or {},
        memberships=memberships,
        verdict=label,
        consensus=consensus or {},
        matched_granules=matched_granules or [],
        tactics=dict(tactics),
        cross_goal=label == "ambiguous" and len(tactics) > 1,
        origin=origin,
    )


def classify(vector: dict, ref: ReferenceIndex, kg: KnowledgeGraphView | None = None,
             top_k: int = DEFAULT_TOP_K,
             sim_floor: Fraction = DEFAULT_SIM_FLOOR,
             certain: Fraction = DEFAULT_CERTAIN,
             min_granule_size: int = DEFAULT_MIN_GRANULE_SIZE) -> GranularVerdict:
    """Classify one observation vector by fuzzy-rough possibility over near granules.

    ``min_granule_size`` is not cosmetic. A granule of size 1 has purity 1.0 *by
    definition*, so a singleton fingerprint would produce a spurious mu = 1.0 and a
    "certain" verdict. Task 2.1 showed those granules are the memorisation failure mode,
    so they are excluded from the evidence pool here.
    """
    scored = score_granules(vector, ref, min_granule_size=min_granule_size)
    return verdict_from_scores(vector, scored, ref, kg, top_k=top_k,
                               sim_floor=sim_floor, certain=certain)


def tactic_consistency(verdict: GranularVerdict, kg: KnowledgeGraphView) -> dict:
    """Normalised P(tactic | evidence) from the granular tactic mass."""
    total = sum(verdict.tactics.values(), Fraction(0))
    if total <= 0:
        return {}
    return {a: v / total for a, v in verdict.tactics.items()}


def rerank_with_kg(verdict: GranularVerdict, kg: KnowledgeGraphView,
                   lam: Fraction = Fraction(1, 2)) -> list[tuple[str, Fraction]]:
    """Symbolic tactic-consistency re-ranking — the ONLY place the KG changes an ORDER.

    Without this the "Rough/Fuzzy + KG" arm of the scope does not exist: the KG could
    annotate a verdict (tactics, mitigations, parent) but never alter which technique
    wins, so it would be indistinguishable from the KG-free arm.

    The perturbation is deliberately bounded: ``mu * (1 + lam * agree)`` where ``agree``
    is how strongly the candidate's tactic is already favoured by the evidence. A
    candidate with no tactic in the KG (``agree = 0``) keeps its score untouched, so the
    statistical evidence still dominates and a missing symbolic edge cannot silently
    promote an arbitrary technique.

    Caveat carried from Task 2.2: 88% of ambiguous granules span MULTIPLE tactics, so
    the tactic signal is weak by construction. Whether this helps or hurts is an
    empirical question for Task 4.3 — it is exposed as a switch, not a claim.
    """
    dist = tactic_consistency(verdict, kg)
    if not dist:
        return verdict.ranked
    scored: list[tuple[str, Fraction]] = []
    for t, mu in verdict.ranked:
        agree = max((dist.get(a, Fraction(0)) for a in kg.tactics(t)), default=Fraction(0))
        scored.append((t, mu * (1 + lam * agree)))
    scored.sort(key=lambda kv: (-kv[1], kv[0]))
    return scored


def symbolic_evidence(verdict: GranularVerdict, kg: KnowledgeGraphView,
                      limit: int = 5) -> dict:
    """Attach ATT&CK symbolic evidence to a verdict.

    The KG contributes what the granular layer cannot know on its own: which attacker
    *goal* the candidates serve, how the candidate TTPs can be *mitigated*, and where a
    sub-technique sits in the ATT&CK hierarchy.
    """
    ranked = verdict.ranked[:limit]
    techniques = []
    for t, mu in ranked:
        techniques.append(
            {
                "technique_id": t,
                "name": kg.name(t),
                "membership": float(mu),
                "tactics": sorted(kg.tactics(t)),
                "parent": kg.parent(t),
                "mitigations": kg.mitigations(t)[:6],
            }
        )

    # mitigations for the confident set if there is one, else for the top candidate
    focus = verdict.lower or ([verdict.top[0]] if verdict.top else [])
    mitigations: set[str] = set()
    for t in focus:
        mitigations.update(kg.mitigations(t))

    return {
        "techniques": techniques,
        "focus": focus,
        "mitigations": sorted(mitigations),
        "mitigation_names": {m: kg.mitigation_names.get(m) for m in sorted(mitigations)},
        "tactics": {kg.tactic_label(k): float(v)
                    for k, v in sorted(verdict.tactics.items(), key=lambda kv: -kv[1])},
        "cross_goal": verdict.cross_goal,
    }


def classify_observation(observation, ref: ReferenceIndex, kg: KnowledgeGraphView | None = None,
                         **kwargs) -> GranularVerdict:
    """Convenience wrapper: an Observation (from log_parser) -> GranularVerdict."""
    vector = observation.attributes()
    vector["command"] = observation.command
    return classify(vector, ref, kg, **kwargs)


# ---------------------------------------------------------------------------
# Neuro-symbolic fusion
# ---------------------------------------------------------------------------
@dataclass
class FusedVerdict:
    """Granular verdict + SLM ranking, fused into one decision."""

    command: str
    granular: GranularVerdict
    proposals: list[dict]
    fused: list[dict]
    strategy: str

    def as_dict(self) -> dict:
        return {
            "command": self.command,
            "strategy": self.strategy,
            "granular_verdict": self.granular.verdict,
            "fused": self.fused,
        }


def fuse(verdict: GranularVerdict, proposals: list, alpha: Fraction = Fraction(1, 2),
         kg: KnowledgeGraphView | None = None) -> list[dict]:
    """Fuse granular membership with the reasoner's confidence.

    ``alpha`` is the weight on the granular signal (1-alpha on the model). The default
    splits them evenly, which is the honest choice before Phase 4 measures either side.
    Techniques the model did not rank keep their granular-only score rather than being
    discarded — the granular layer is the part that represents uncertainty.
    """
    model: dict[str, Fraction] = {}
    for p in proposals:
        tid = p.technique_id if hasattr(p, "technique_id") else p.get("technique_id")
        conf = p.confidence if hasattr(p, "confidence") else p.get("confidence", 0.0)
        try:
            model[tid] = Fraction(str(round(float(conf), 6))).limit_denominator(10**6)
        except (TypeError, ValueError):
            model[tid] = Fraction(0)

    ids = list(dict.fromkeys(list(verdict.memberships) + list(model)))
    out = []
    for t in ids:
        g = verdict.memberships.get(t, Fraction(0))
        m = model.get(t, Fraction(0))
        score = alpha * g + (1 - alpha) * m
        out.append(
            {
                "technique_id": t,
                "name": kg.name(t) if kg else None,
                "granular": float(g),
                "model": float(m),
                "score": float(score),
                "source": "both" if (g > 0 and m > 0) else ("granular" if g > 0 else "model"),
            }
        )
    out.sort(key=lambda r: (-r["score"], r["technique_id"]))
    return out


def reason_observation(observation, ref: ReferenceIndex, kg: KnowledgeGraphView,
                       reasoner, alpha: Fraction = Fraction(1, 2),
                       session_features: dict | None = None) -> FusedVerdict:
    """Full pipeline for one command: granular -> KG -> SLM -> fuse."""
    verdict = classify_observation(observation, ref, kg)
    candidates = verdict.upper
    names = {t: kg.name(t) for t in candidates}
    context = {
        "memberships": {t: str(mu) for t, mu in verdict.ranked},
        "technique_names": names,
        "kg_tactics": [kg.tactic_label(t) for t in verdict.tactics],
    }
    if session_features:
        context["session_features"] = session_features

    proposals = reasoner.propose(observation.command, candidates, context) if candidates else []
    fused = fuse(verdict, proposals, alpha=alpha, kg=kg)
    return FusedVerdict(
        command=observation.command,
        granular=verdict,
        proposals=[p.as_dict() if hasattr(p, "as_dict") else p for p in proposals],
        fused=fused,
        strategy=f"granular+{getattr(reasoner, 'name', 'reasoner')}",
    )
