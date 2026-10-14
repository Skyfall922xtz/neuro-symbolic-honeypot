"""Phase 4 / Task 4.1 — deterministic replay harness.

WHY DETERMINISTIC
-----------------
A thesis claim has to be reproducible. If the "attacker" were random, every run would
produce different numbers and any difference between ablation arms could be noise. Replay
fixes the input, so a difference between two configs is attributable to the config.

WHAT THIS IS *NOT*
------------------
Replay alone cannot test the word **adaptive**. It is an OPEN loop: the honeypot's
response never changes what the attacker does next, so dwell time and engagement can only
be measured as *intent*, never as effect. That is why this module is a foundation, not the
whole evaluation. **Task 4.4** adds a closed-loop driver (a deterministic attacker policy
that reacts to the honeypot's response) so the adaptive claim becomes testable.

DESIGN
------
A `ReplaySession` is a scripted attacker: an ordered list of observations that all carry
the same ground-truth technique (the attacker is working one objective). A `SystemConfig`
maps an observation to a `Prediction`. The harness runs any config over the same sessions
and reports the same metrics, which is exactly what an ablation needs.
"""

from __future__ import annotations

import json
import time
from abc import ABC, abstractmethod
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

# Candidate budgets at which every arm is scored. An ablation that compares arms at
# their OWN native budget is not a controlled comparison: the granular arm emits ~31
# candidates and semantic retrieval emits 5, so "55% vs 39%" would be measuring the
# budget, not the method. Every arm is therefore also scored as containment@K on its
# ORDERED hypothesis list, for the same K.
DEFAULT_BUDGETS: tuple[int, ...] = (1, 3, 5, 10, 20, 50)


# ---------------------------------------------------------------------------
# Sessions
# ---------------------------------------------------------------------------
@dataclass
class ReplayObservation:
    session_id: str
    index: int
    command: str
    technique_id: str                 # ground truth
    row: dict = field(default_factory=dict)   # coarsened decision row

    def as_dict(self) -> dict:
        return {
            "session_id": self.session_id,
            "index": self.index,
            "command": self.command,
            "technique_id": self.technique_id,
            # the coarsened feature vector MUST travel with the artifact: without it a
            # reloaded session cannot be classified at all, and the harness silently
            # returns zero predictions instead of failing loudly.
            "row": self.row,
        }


@dataclass
class ReplaySession:
    session_id: str
    technique_id: str
    observations: list[ReplayObservation] = field(default_factory=list)

    def __len__(self) -> int:
        return len(self.observations)

    def as_dict(self) -> dict:
        return {
            "session_id": self.session_id,
            "technique_id": self.technique_id,
            "observations": [o.as_dict() for o in self.observations],
        }


def build_sessions(rows: list[dict], limit_per_technique: int | None = None,
                   min_observations: int = 1) -> list[ReplaySession]:
    """Group labelled rows into one scripted session per technique (deterministic order).

    Grouping by technique models "an attacker pursuing one objective". Ordering is by
    row index, so the replay is byte-for-byte reproducible.
    """
    by_tech: dict[str, list[dict]] = {}
    for r in rows:
        by_tech.setdefault(r["technique_id"], []).append(r)

    sessions: list[ReplaySession] = []
    for tech in sorted(by_tech):
        chosen = by_tech[tech]
        if limit_per_technique:
            chosen = chosen[:limit_per_technique]
        if len(chosen) < min_observations:
            continue
        sid = f"replay-{tech}"
        obs = [
            ReplayObservation(session_id=sid, index=i, command=r.get("command", ""),
                              technique_id=tech, row=r)
            for i, r in enumerate(chosen)
        ]
        sessions.append(ReplaySession(session_id=sid, technique_id=tech, observations=obs))
    return sessions


def subsample_sessions(sessions: list[ReplaySession], n: int) -> list[ReplaySession]:
    """Deterministic spread sample of `n` sessions — no RNG.

    Needed by the offline SLM arm, which cannot sweep the whole replay (~432 s/command for
    the 27B). A stride sample over the session ids spreads the sample across techniques
    instead of taking one alphabetical block, and because it is arithmetic it reproduces
    exactly on every machine.
    """
    if n >= len(sessions) or n <= 0:
        return list(sessions)
    ordered = sorted(sessions, key=lambda s: s.session_id)
    step = len(ordered) / n
    idx = sorted({int(i * step) for i in range(n)})
    return [ordered[i] for i in idx]


def save_sessions(sessions: list[ReplaySession], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "n_sessions": len(sessions),
                "n_observations": sum(len(s) for s in sessions),
                "n_techniques": len({s.technique_id for s in sessions}),
                "sessions": [s.as_dict() for s in sessions],
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )


def load_sessions(path: Path) -> list[ReplaySession]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    return [
        ReplaySession(
            session_id=s["session_id"],
            technique_id=s["technique_id"],
            observations=[
                ReplayObservation(session_id=o["session_id"], index=o["index"],
                                  command=o["command"], technique_id=o["technique_id"],
                                  row=o.get("row", {}))
                for o in s["observations"]
            ],
        )
        for s in payload["sessions"]
    ]


# ---------------------------------------------------------------------------
# Configs (ablation arms)
# ---------------------------------------------------------------------------
@dataclass
class Prediction:
    top1: str | None
    ranked: list[str] = field(default_factory=list)
    candidate_set: list[str] = field(default_factory=list)
    latency_ms: float = 0.0


def restrict(prediction: Prediction, allowed: set[str] | None) -> Prediction:
    """Confine a prediction to a closed label space (used for the closed-vocabulary arm).

    Applied centrally by the harness so every arm is filtered identically — a per-arm
    filter would reintroduce exactly the drift the harness exists to remove. A top-1
    outside the allowed set falls back to the best allowed hypothesis; an arm with
    nothing left is honestly silent (`top1=None`) rather than guessing.
    """
    if allowed is None:
        return prediction
    ranked = [t for t in prediction.ranked if t in allowed]
    cand = [t for t in prediction.candidate_set if t in allowed]
    top1 = prediction.top1 if prediction.top1 in allowed else (ranked[0] if ranked else None)
    return Prediction(top1=top1, ranked=ranked, candidate_set=cand,
                      latency_ms=prediction.latency_ms)


class SystemConfig(ABC):
    """One ablation arm. `predict` maps a single observation to a prediction."""

    name: str = "config"

    @abstractmethod
    def predict(self, observation: ReplayObservation) -> Prediction:
        ...

    def prepare(self, train_rows: list[dict]) -> None:
        """Optional one-off setup (index build). Default: nothing."""

    def warm(self, commands: list[str]) -> None:
        """Optional pre-scoring hook. Default: nothing.

        Exists so an arm whose per-prediction cost is an expensive side effect (the
        semantic arm calls an embedding server) can pay that cost ONCE, batched, instead
        of once per observation. It is called with the union of every command in the
        replay, so the same work is not repeated across the open- and closed-vocabulary
        passes of the same arm.
        """

    def warm_sessions(self, sessions: list["ReplaySession"]) -> None:
        """Optional prefetch hook that sees the whole session list. Default: nothing.

        `warm()` gets bare commands, which suffices when an arm's one-off cost depends only
        on the command (the semantic arm's embeddings). An SLM arm's cost also depends on
        the CANDIDATE SET it is handed, and that set is derived from the observation row —
        so such an arm needs the sessions, not just the commands. The two hooks exist
        because those are two genuinely different shapes of one-off cost.
        """

    def metrics(self) -> dict:
        """Optional arm-specific metrics merged into the harness result. Default: none."""
        return {}


class MajorityConfig(SystemConfig):
    """Static/dumb baseline: always answer the most frequent training technique.

    This is the floor the whole project has to clear. It is deliberately stupid.
    """

    name = "A: static (majority class)"

    def __init__(self) -> None:
        self.majority: str | None = None
        self.ranking: list[str] = []

    def prepare(self, train_rows: list[dict]) -> None:
        counts = Counter(r["technique_id"] for r in train_rows)
        self.ranking = [t for t, _ in counts.most_common()]
        self.majority = self.ranking[0] if self.ranking else None

    def predict(self, observation: ReplayObservation) -> Prediction:
        return Prediction(top1=self.majority, ranked=list(self.ranking),
                          candidate_set=[self.majority] if self.majority else [])


class GranularConfig(SystemConfig):
    """Rough/Fuzzy granular layer. `kg_rerank=True` enables the symbolic arm.

    HONEST NAMING (Task 4.0): with ``kg_rerank=False`` the KG is attached only to
    ANNOTATE the verdict (tactics / mitigations / parent) and does **not** change the
    ranking, so this arm is Rough-Fuzzy only and is named accordingly. The scope's
    "Rough/Fuzzy + KG" arm is ``kg_rerank=True``, which applies the bounded symbolic
    tactic-consistency re-rank from ``granular_engine.rerank_with_kg``.
    """

    name = "D: rough-fuzzy granular (KG annotates only)"

    def __init__(self, kg=None, top_k: int | None = None, kg_rerank: bool = False,
                 kg_lambda=None) -> None:
        self.kg = kg
        self.top_k = top_k
        self.kg_rerank = kg_rerank
        self.kg_lambda = kg_lambda
        self.ref = None

    def prepare(self, train_rows: list[dict]) -> None:
        from ..granular.behavior_table import CONDITION_ATTRS
        from ..reasoning.granular_engine import ReferenceIndex

        self.ref = ReferenceIndex.build(train_rows, CONDITION_ATTRS, "technique_id")

    def predict(self, observation: ReplayObservation) -> Prediction:
        from fractions import Fraction

        from ..reasoning.granular_engine import classify, rerank_with_kg

        t0 = time.perf_counter()
        v = classify(observation.row, self.ref, self.kg)
        if self.kg_rerank and self.kg is not None:
            lam = self.kg_lambda if self.kg_lambda is not None else Fraction(1, 2)
            ranked = [t for t, _ in rerank_with_kg(v, self.kg, lam=lam)]
        else:
            ranked = [t for t, _ in v.ranked]
        dt = (time.perf_counter() - t0) * 1000
        return Prediction(top1=ranked[0] if ranked else None, ranked=ranked,
                          candidate_set=list(v.upper), latency_ms=dt)


class GranularKGConfig(GranularConfig):
    """Scope arm: Rough/Fuzzy + KG — the symbolic layer is allowed to re-rank."""

    name = "RF+KG: rough-fuzzy + symbolic tactic re-rank"

    def __init__(self, kg=None, top_k: int | None = None, kg_lambda=None) -> None:
        super().__init__(kg=kg, top_k=top_k, kg_rerank=True, kg_lambda=kg_lambda)


class SLMReasonerConfig(GranularConfig):
    """Scope arm FULL: granular candidates -> SLM re-rank (the model ADVISES).

    Division of labour, enforced in code rather than by convention: the granular layer
    produces the candidate set and the SLM may only RE-ORDER it. Any technique the model
    invents is rejected by the reasoner, and every candidate the model omits is kept.

    `ranked` is the model's ordering FOLLOWED BY the remaining granular ordering, not just
    the top-N the model saw. That matters for the ablation: if the arm returned only its N
    candidates, its containment@K would be capped by N and it would look worse than the
    granular arm at large K for a reason that has nothing to do with the model. Appending
    the tail keeps the candidate pool identical to the granular arm, so the ONLY difference
    between this arm and `GranularConfig` is the re-ordering — which is exactly the effect
    under test.
    """

    def __init__(self, reasoner, kg=None, top_k: int | None = None,
                 max_candidates: int = 8, name: str | None = None) -> None:
        super().__init__(kg=kg, top_k=top_k, kg_rerank=False)
        self.reasoner = reasoner
        self.max_candidates = max_candidates
        self.name = name or f"FULL: granular+KG+SLM({getattr(reasoner, 'name', '?')})"

    def _question(self, observation: ReplayObservation):
        """The (candidates, context, verdict) this arm hands the model for one observation.

        Shared by `predict` and `warm_sessions` so the prefetch asks the model EXACTLY the
        question the scoring pass will ask — if the two ever diverged, the cache would miss
        on every observation and the sweep would silently run at model speed again.
        """
        from ..reasoning.granular_engine import classify

        v = classify(observation.row, self.ref, self.kg)
        candidates = [t for t, _ in v.ranked][: self.max_candidates]
        context = {
            "memberships": {t: str(mu) for t, mu in v.ranked},
            "technique_names": {t: (self.kg.name(t) if self.kg else None) for t in candidates},
            "kg_tactics": ([self.kg.tactic_label(a) for a in v.tactics] if self.kg else []),
        }
        return candidates, context, v

    def warm_sessions(self, sessions: list[ReplaySession]) -> None:
        """Prefetch the re-rank cache for every observation, concurrently."""
        prefetch = getattr(self.reasoner, "prefetch_rerank", None)
        if prefetch is None:
            return
        calls = []
        for s in sessions:
            for o in s.observations:
                candidates, context, _v = self._question(o)
                if candidates:
                    calls.append((o.command, candidates, context))
        prefetch(calls)

    def predict(self, observation: ReplayObservation) -> Prediction:
        t0 = time.perf_counter()
        candidates, context, v = self._question(observation)
        if not candidates:
            return Prediction(top1=None, ranked=[], candidate_set=[],
                              latency_ms=(time.perf_counter() - t0) * 1000)
        granular_order = [t for t, _ in v.ranked]
        proposals = self.reasoner.propose(observation.command, candidates, context)
        # Defence in depth: `LlamaServerReasoner` already rejects ids outside the candidate
        # set, but the guarantee that the model may only RE-ORDER must hold for ANY
        # reasoner plugged into this arm, so it is enforced here too.
        allowed = set(candidates)
        model_order = [p.technique_id for p in
                       sorted(proposals, key=lambda p: (-p.confidence, p.technique_id))
                       if p.technique_id in allowed]
        ranked = model_order + [t for t in granular_order if t not in set(model_order)]
        dt = (time.perf_counter() - t0) * 1000
        return Prediction(top1=ranked[0] if ranked else None, ranked=ranked,
                          candidate_set=list(v.upper), latency_ms=dt)

    def metrics(self) -> dict:
        stats = getattr(self.reasoner, "stats", None)
        return {"slm": dict(stats)} if stats else {}


class SLMOnlyConfig(SystemConfig):
    """Scope arm 1 — the SLM alone: the model proposes TTPs from its own knowledge.

    The scope's Task 4.3 names four configs and this is the first, "SLM-only". It is the
    FLOOR of the neuro-symbolic progression (SLM-only -> SLM+KG -> RF+KG -> Full), so it
    is built to give the model no help at all: no granular candidate set, no knowledge
    graph, no semantic index. The model reads one command and names techniques.

    Two honest properties follow, and both are reported rather than hidden. The candidate
    set can be no larger than the model is willing to name, so `containment@K` is capped
    at the model's output length. And a hallucinated id — one that is not in the ATT&CK
    vocabulary — is DROPPED, so inventing ids cannot inflate the arm's candidate set.
    """

    name = "SLM-only: model proposes from the ATT&CK vocabulary"

    def __init__(self, reasoner, vocabulary: set[str] | None = None, limit: int = 8,
                 name: str | None = None) -> None:
        self.reasoner = reasoner
        self.vocabulary = vocabulary
        self.limit = limit
        self.name = name or f"SLM-only ({getattr(reasoner, 'name', '?')})"

    def predict(self, observation: ReplayObservation) -> Prediction:
        t0 = time.perf_counter()
        proposals = self.reasoner.propose_open(observation.command, self.vocabulary,
                                               self.limit)
        ranked = [p.technique_id for p in proposals]
        dt = (time.perf_counter() - t0) * 1000
        return Prediction(top1=ranked[0] if ranked else None, ranked=ranked,
                          candidate_set=list(ranked), latency_ms=dt)

    def warm(self, commands: list[str]) -> None:
        """Fill the open-recall cache CONCURRENTLY, once, before scoring.

        The model is asked each distinct command exactly once and the harness then replays
        from cache, so the closed-vocabulary pass costs nothing extra. Without this the
        sweep runs at ~5 s/command (Ollama's per-request overhead dominates its 0.3 s of
        compute); with it, ~1.1 s. The answers are unchanged — same prompt, same
        temperature 0 — only the transport is parallel.
        """
        prefetch = getattr(self.reasoner, "prefetch_open", None)
        if prefetch is not None:
            prefetch(commands, self.vocabulary, self.limit)

    def metrics(self) -> dict:
        stats = getattr(self.reasoner, "stats", None)
        return {"slm": dict(stats)} if stats else {}


class SLMKGConfig(SLMOnlyConfig):
    """Scope arm 2 — SLM + KG: the model proposes, the knowledge graph re-ranks.

    The KG contributes the one thing a model cannot know from a bare command: which
    ATT&CK TACTIC each proposed technique serves. The re-rank is the SAME bounded
    tactic-consistency operator the RF+KG arm uses (`rerank_with_kg`), applied to a
    verdict built from the model's own confidences — so the difference between this arm
    and SLM-only is exactly the symbolic layer, and nothing else.
    """

    name = "SLM+KG: model proposes, symbolic tactic re-rank"

    def __init__(self, reasoner, kg=None, vocabulary: set[str] | None = None,
                 limit: int = 8, kg_lambda=None, name: str | None = None) -> None:
        super().__init__(reasoner, vocabulary=vocabulary, limit=limit)
        self.kg = kg
        self.kg_lambda = kg_lambda
        self.name = name or f"SLM+KG ({getattr(reasoner, 'name', '?')})"

    def predict(self, observation: ReplayObservation) -> Prediction:
        from fractions import Fraction

        from ..reasoning.granular_engine import GranularVerdict, rerank_with_kg

        t0 = time.perf_counter()
        proposals = self.reasoner.propose_open(observation.command, self.vocabulary,
                                               self.limit)
        if not proposals:
            return Prediction(top1=None, ranked=[], candidate_set=[],
                              latency_ms=(time.perf_counter() - t0) * 1000)
        # The model's confidences become the membership mass; the tactic mass is that
        # mass spread evenly over the tactics the KG says each technique serves.
        memberships = {p.technique_id: Fraction(round(p.confidence * 1000), 1000)
                       for p in proposals}
        tactics: dict[str, Fraction] = {}
        for tid, mu in memberships.items():
            served = self.kg.tactics(tid) if self.kg else set()
            for tactic in served:
                tactics[tactic] = tactics.get(tactic, Fraction(0)) + mu / len(served)
        verdict = GranularVerdict(command=observation.command, vector={},
                                  memberships=memberships, verdict="ambiguous",
                                  tactics=tactics)
        if self.kg is not None:
            lam = self.kg_lambda if self.kg_lambda is not None else Fraction(1, 2)
            ranked = [t for t, _ in rerank_with_kg(verdict, self.kg, lam=lam)]
        else:
            ranked = [t for t, _ in verdict.ranked]
        dt = (time.perf_counter() - t0) * 1000
        return Prediction(top1=ranked[0] if ranked else None, ranked=ranked,
                          candidate_set=list(ranked), latency_ms=dt)


class SemanticConfig(SystemConfig):
    """Semantic retrieval baseline (Task 1.3 definition index).

    Included deliberately: Task 1.6 showed semantic retrieval BEATS the granular layer on
    ranking (top-1 20.0% vs 12.5%), so an ablation that omitted it would be flattering and
    incomplete.
    """

    name = "S: semantic retrieval"

    def __init__(self, embed_fn=None, top_k: int = 5) -> None:
        self._embed = embed_fn
        self.top_k = top_k
        self.ids: list[str] = []
        self.matrix = None
        self._cache: dict[str, "object"] = {}

    def prepare(self, train_rows: list[dict]) -> None:
        from ..kg.semantic_search import load_index

        self.ids, self.matrix = load_index()

    def warm(self, commands: list[str]) -> None:
        """Batch-embed every distinct command once, up front.

        Without this the arm issues one HTTP round-trip per observation — and the open
        and closed conditions repeat all of them. Deduping turns ~800 calls into ~13
        batched ones and makes the closed condition free.
        """
        from ..kg.semantic_search import embed_texts

        todo = sorted({c for c in commands if c not in self._cache})
        if not todo:
            return
        vecs = embed_texts(todo)
        for c, v in zip(todo, vecs):
            self._cache[c] = v

    def _vector(self, command: str):
        from ..kg.semantic_search import embed_texts

        v = self._cache.get(command)
        if v is None:
            v = embed_texts([command or ""])[0]
            self._cache[command] = v
        return v

    def predict(self, observation: ReplayObservation) -> Prediction:
        t0 = time.perf_counter()
        q = self._vector(observation.command or "")
        scores = self.matrix @ q
        order = scores.argsort()[::-1]
        ranked: list[str] = []
        for i in order:
            t = self.ids[int(i)]
            if t not in ranked:
                ranked.append(t)
        dt = (time.perf_counter() - t0) * 1000
        return Prediction(top1=ranked[0] if ranked else None, ranked=ranked,
                          candidate_set=ranked[: self.top_k], latency_ms=dt)


# ---------------------------------------------------------------------------
# Harness + metrics
# ---------------------------------------------------------------------------
def _prf(preds: list[str | None], truths: list[str]) -> dict:
    """Macro precision / recall / F1 over top-1 predictions."""
    labels = sorted(set(truths) | {p for p in preds if p})
    if not labels:
        return {"precision": 0.0, "recall": 0.0, "f1": 0.0}
    precs, recs = [], []
    for lab in labels:
        tp = sum(1 for p, t in zip(preds, truths) if p == lab and t == lab)
        fp = sum(1 for p, t in zip(preds, truths) if p == lab and t != lab)
        fn = sum(1 for p, t in zip(preds, truths) if p != lab and t == lab)
        precs.append(tp / (tp + fp) if (tp + fp) else 0.0)
        recs.append(tp / (tp + fn) if (tp + fn) else 0.0)
    p = sum(precs) / len(precs)
    r = sum(recs) / len(recs)
    return {"precision": p, "recall": r, "f1": (2 * p * r / (p + r)) if (p + r) else 0.0}


def run_harness(sessions: list[ReplaySession], config: SystemConfig,
                train_rows: list[dict],
                label_space: set[str] | None = None,
                budgets: tuple[int, ...] = DEFAULT_BUDGETS) -> dict:
    """Run one config over the scripted attacker sessions and collect metrics.

    ``label_space``
        If given, every arm's prediction is confined to this closed vocabulary BEFORE
        scoring (see ``restrict``). This is what makes the semantic and granular arms
        comparable: the granular reference is built from the train split and can only
        ever name the ~344 techniques that appear there, while the semantic index spans
        all 697 active ATT&CK techniques. Scoring them against each other without
        controlling that is comparing label-space sizes, not methods. Pass
        ``label_space=None`` for the open-vocabulary condition and the train label set
        for the closed one — report both.

    ``budgets``
        Every arm is additionally scored as ``containment@K`` on its ordered hypothesis
        list, for each K here. This is the matched-budget comparison the ablation needs;
        ``containment`` (native candidate set) is kept separately because it is the
        number the Task 4.1 gate already pins.
    """
    config.prepare(train_rows)

    # Let an arm pay one-off costs (embedding) once, batched, before scoring starts.
    t_warm0 = time.perf_counter()
    config.warm([o.command for s in sessions for o in s.observations])
    warm_ms = (time.perf_counter() - t_warm0) * 1000

    # A SESSION-level prefetch (an SLM arm filling its cache concurrently) is timed
    # separately and NOT folded into the latency figures: it is a batch pass whose cost is
    # a property of the worker pool, not of one command, and charging it to the per-command
    # latency would misreport both. It is returned as `prefetch_s` instead.
    t_pre0 = time.perf_counter()
    config.warm_sessions(sessions)
    prefetch_s = time.perf_counter() - t_pre0

    preds: list[str | None] = []
    truths: list[str] = []
    rankeds: list[list[str]] = []
    latencies: list[float] = []
    candidate_sizes: list[int] = []
    contain_hits = 0
    budget_hits: dict[int, int] = {k: 0 for k in budgets}
    ttp_per_session: list[int] = []

    for s in sessions:
        identified: set[str] = set()
        for o in s.observations:
            p = restrict(config.predict(o), label_space)
            preds.append(p.top1)
            truths.append(o.technique_id)
            rankeds.append(p.ranked)
            latencies.append(p.latency_ms)
            candidate_sizes.append(len(p.candidate_set))
            if o.technique_id in set(p.candidate_set):
                contain_hits += 1
            for k in budgets:
                if o.technique_id in p.ranked[:k]:
                    budget_hits[k] += 1
            if p.top1:
                identified.add(p.top1)
        ttp_per_session.append(len(identified))

    n = len(truths)
    top1 = sum(1 for p, t in zip(preds, truths) if p == t) / n if n else 0.0
    top3 = sum(1 for r, t in zip(rankeds, truths) if t in r[:3]) / n if n else 0.0
    prf = _prf(preds, truths)
    mean_latency = sum(latencies) / n if n else 0.0
    embed_per_obs = warm_ms / n if n else 0.0

    return {
        "config": config.name,
        "observations": n,
        "sessions": len(sessions),
        "label_space": len(label_space) if label_space is not None else None,
        "top1": top1,
        "top3": top3,
        "containment": contain_hits / n if n else 0.0,
        "containment_at": {k: (budget_hits[k] / n if n else 0.0) for k in budgets},
        "precision": prf["precision"],
        "recall": prf["recall"],
        "f1": prf["f1"],
        "mean_candidate_size": sum(candidate_sizes) / n if n else 0.0,
        # `mean_latency_ms` is the HOT path only (embedding already warmed). Because a
        # deployment sees a NEW command every time, the honest per-command figure adds the
        # amortised warm cost, which is reported separately rather than folded in silently.
        "mean_latency_ms": mean_latency,
        "warm_ms": warm_ms,
        "prefetch_s": prefetch_s,
        "embed_ms_per_obs": embed_per_obs,
        "mean_latency_with_embed_ms": mean_latency + embed_per_obs,
        "ttp_per_session": sum(ttp_per_session) / len(ttp_per_session) if ttp_per_session else 0.0,
        "arm_metrics": config.metrics(),
    }
