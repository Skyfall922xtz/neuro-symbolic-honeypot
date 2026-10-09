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
whole evaluation. Task 4.2 adds a closed-loop driver (a deterministic attacker policy that
reacts to the honeypot's response) so the adaptive claim becomes testable.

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


class SystemConfig(ABC):
    """One ablation arm. `predict` maps a single observation to a prediction."""

    name: str = "config"

    @abstractmethod
    def predict(self, observation: ReplayObservation) -> Prediction:
        ...

    def prepare(self, train_rows: list[dict]) -> None:
        """Optional one-off setup (index build). Default: nothing."""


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
    """Rough/Fuzzy granular layer only (no SLM, no KG enrichment)."""

    name = "D: Rough-Fuzzy + KG"

    def __init__(self, kg=None, top_k: int | None = None) -> None:
        self.kg = kg
        self.top_k = top_k
        self.ref = None

    def prepare(self, train_rows: list[dict]) -> None:
        from ..granular.behavior_table import CONDITION_ATTRS
        from ..reasoning.granular_engine import ReferenceIndex

        self.ref = ReferenceIndex.build(train_rows, CONDITION_ATTRS, "technique_id")

    def predict(self, observation: ReplayObservation) -> Prediction:
        from ..reasoning.granular_engine import classify

        t0 = time.perf_counter()
        v = classify(observation.row, self.ref, self.kg)
        dt = (time.perf_counter() - t0) * 1000
        ranked = [t for t, _ in v.ranked]
        return Prediction(top1=ranked[0] if ranked else None, ranked=ranked,
                          candidate_set=list(v.upper), latency_ms=dt)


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

    def prepare(self, train_rows: list[dict]) -> None:
        from ..kg.semantic_search import load_index

        self.ids, self.matrix = load_index()

    def predict(self, observation: ReplayObservation) -> Prediction:
        from ..kg.semantic_search import embed_texts

        t0 = time.perf_counter()
        q = embed_texts([observation.command or ""])[0]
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
                train_rows: list[dict]) -> dict:
    """Run one config over the scripted attacker sessions and collect metrics."""
    config.prepare(train_rows)

    preds: list[str | None] = []
    truths: list[str] = []
    rankeds: list[list[str]] = []
    latencies: list[float] = []
    candidate_sizes: list[int] = []
    contain_hits = 0
    ttp_per_session: list[int] = []

    for s in sessions:
        identified: set[str] = set()
        for o in s.observations:
            p = config.predict(o)
            preds.append(p.top1)
            truths.append(o.technique_id)
            rankeds.append(p.ranked)
            latencies.append(p.latency_ms)
            candidate_sizes.append(len(p.candidate_set))
            if o.technique_id in set(p.candidate_set):
                contain_hits += 1
            if p.top1:
                identified.add(p.top1)
        ttp_per_session.append(len(identified))

    n = len(truths)
    top1 = sum(1 for p, t in zip(preds, truths) if p == t) / n if n else 0.0
    top3 = sum(1 for r, t in zip(rankeds, truths) if t in r[:3]) / n if n else 0.0
    prf = _prf(preds, truths)

    return {
        "config": config.name,
        "observations": n,
        "sessions": len(sessions),
        "top1": top1,
        "top3": top3,
        "containment": contain_hits / n if n else 0.0,
        "precision": prf["precision"],
        "recall": prf["recall"],
        "f1": prf["f1"],
        "mean_candidate_size": sum(candidate_sizes) / n if n else 0.0,
        "mean_latency_ms": sum(latencies) / n if n else 0.0,
        "ttp_per_session": sum(ttp_per_session) / len(ttp_per_session) if ttp_per_session else 0.0,
    }
