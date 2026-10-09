"""Phase 4 / Task 4.5 — metrics consolidation.

The evaluation is spread across three tasks (4.3 ablation, 4.4 closed loop, plus the
Phase 2 rough-fuzzy analysis). This module pulls every committed artifact into ONE
authoritative metrics table for the final write-up. It is a pure reader/aggregator:
the expensive arms' numbers are taken from their committed artifacts and only cheap,
deterministic composites (precision@K, F1@K, overhead ratios, micro P/R/F1) are
derived here. No model inference is triggered.

Functions are deliberately small and side-effect free so they are unit-testable
(`tests/test_metrics.py`) and so the gate (`scripts/45_verify_task_4_5.py`) can
reuse them.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..common.paths import PROCESSED_DIR

_ARM_LABELS = {
    "A": "A: static (majority class)",
    "S": "S: semantic retrieval",
    "D": "D: rough-fuzzy granular",
    "RFKG": "RF+KG: symbolic re-rank",
    "FULL_ONLINE": "FULL: granular + 3B SLM re-rank (online)",
    "FULL_OFFLINE": "FULL: granular + 27B SLM re-rank (offline)",
}


# ---------------------------------------------------------------------------
# Pure helpers (unit-tested)
# ---------------------------------------------------------------------------
def precision_at_k(recall_at_k: float, k: int) -> float:
    """Single-relevant ranking precision@k.

    Each observation has exactly one true technique, so the average number of
    relevant items in the top-k equals the recall@k. Hence P@k = R@k / k.
    """
    if k <= 0:
        return 0.0
    return recall_at_k / k


def f1_at_k(recall_at_k: float, k: int) -> float:
    """Single-relevant F1@k, derived from recall@k (see ``precision_at_k``)."""
    p = precision_at_k(recall_at_k, k)
    if p + recall_at_k <= 0:
        return 0.0
    return 2 * p * recall_at_k / (p + recall_at_k)


def overhead_ratio(value: float, baseline: float) -> float:
    """value / baseline, with the sensible special cases.

    inf signals an unbounded claim (baseline cost is zero); 0.0 signals no cost.
    """
    if baseline == 0:
        return float("inf") if value else 0.0
    return value / baseline


def micro_prf(accuracy_top1: float) -> dict[str, float]:
    """Single-label, single-prediction classification: micro P = R = F1 = accuracy."""
    return {
        "precision": accuracy_top1,
        "recall": accuracy_top1,
        "f1": accuracy_top1,
    }


def _load(name: str) -> Any:
    return json.loads((PROCESSED_DIR / name).read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Classification block (ablation 4.3) — both label-space conditions
# ---------------------------------------------------------------------------
def _arm_block(v: dict) -> dict:
    recall_at = {int(k): float(r) for k, r in v["containment_at"].items()}
    p_at = {k: precision_at_k(r, k) for k, r in recall_at.items()}
    f1_at = {k: f1_at_k(r, k) for k, r in recall_at.items()}
    top1 = float(v["top1"])
    return {
        "label_space": v.get("label_space"),
        "observations": v["observations"],
        "sessions": v["sessions"],
        "accuracy_top1": top1,
        "macro_precision": float(v["precision"]),
        "macro_recall": float(v["recall"]),
        "macro_f1": float(v["f1"]),
        "micro_precision": top1,
        "micro_recall": top1,
        "micro_f1": top1,
        "containment_native": float(v["containment"]),
        "containment_at": {str(k): round(r, 4) for k, r in recall_at.items()},
        "precision_at": {str(k): round(p, 4) for k, p in p_at.items()},
        "f1_at": {str(k): round(f1, 4) for k, f1 in f1_at.items()},
        "mean_latency_ms": float(v["mean_latency_ms"]),
        "embed_ms_per_obs": float(v["embed_ms_per_obs"]),
        "mean_latency_with_embed_ms": float(v["mean_latency_with_embed_ms"]),
        "mean_candidate_size": float(v["mean_candidate_size"]),
        "ttp_per_session": float(v["ttp_per_session"]),
    }


def _classification_block(full: dict) -> dict:
    out: dict[str, Any] = {}
    for arm, conds in full.items():
        out[arm] = {cond: _arm_block(conds[cond]) for cond in ("closed", "open")}
    return out


# ---------------------------------------------------------------------------
# Top-level builder
# ---------------------------------------------------------------------------
def build_consolidated_metrics() -> dict:
    """Read every committed artifact and assemble the single metrics table."""
    ab = _load("ablation.json")
    cl = _load("closed_loop.json")
    ap = _load("approximations.json")
    gr = _load("granules.json")
    bds = _load("behavior_dataset_stats.json")

    # 1. classification (full corpus) + offline subsample (n=18, SLM arms)
    classification = _classification_block(ab["full_corpus"])
    offline = {
        arm: {cond: _arm_block(ab["offline_subsample"][arm][cond])
              for cond in ("closed", "open")}
        for arm in ab["offline_subsample"]
    }

    # 2. ambiguity / boundary coverage (rough-fuzzy, Task 2.3)
    vs = ap["verdict_summary"]
    ambiguity = {
        "records": vs["records"],
        "pct_certain": float(vs["pct_certain"]),
        "pct_ambiguous": 1.0 - float(vs["pct_certain"]),
        "max_candidates": vs["max_candidates"],
        "beta_sweep": ap["beta_sweep"],
    }

    # 3. granule lattice purity ramp (Task 2.2)
    lattice = {
        lvl: {
            "attrs": info.get("attrs"),
            "granules": info["summary"]["granules"],
            "certain_granules": info["summary"]["certain_granules"],
            "ambiguous_granules": info["summary"]["ambiguous_granules"],
            "mean_purity": round(info["summary"]["mean_purity"], 4),
            "mean_size": round(info["summary"]["mean_size"], 4),
            "singleton_granules": info["summary"]["singleton_granules"],
        }
        for lvl, info in gr["levels"].items()
    }

    # 4. closed loop (Task 4.4)
    closed_loop = cl["controllers"]
    sensitivity = cl["sensitivity"]

    # 5. overhead — the marginal cost of the granular neuro-symbolic layer
    sem = classification["S"]["closed"]
    sem_open = classification["S"]["open"]
    gran = classification["D"]["closed"]
    # The FULL(3B) arm only invokes the SLM in the *open* pass (closed numbers reuse the
    # already-paid open predictions), so its honest per-observation cost is the open latency.
    # It is compared against the semantic arm's OPEN hot-path (2.82 ms) for an
    # apples-to-apples "both paying their real per-command cost" comparison.
    full = classification["FULL_ONLINE"]["open"]
    overhead = {
        "latency_ratio_granular_vs_semantic": round(
            overhead_ratio(gran["mean_latency_ms"], sem["mean_latency_ms"]), 2),
        "latency_ratio_full_vs_semantic": round(
            overhead_ratio(full["mean_latency_ms"], sem_open["mean_latency_ms"]), 2),
        "latency_ratio_full_vs_granular": round(
            overhead_ratio(full["mean_latency_ms"], gran["mean_latency_ms"]), 2),
        "candidate_overhead_granular_vs_semantic": round(
            overhead_ratio(gran["mean_candidate_size"], sem["mean_candidate_size"]), 2),
        "accuracy_ratio_granular_vs_semantic": round(
            overhead_ratio(gran["accuracy_top1"], sem["accuracy_top1"]), 3),
        "accuracy_ratio_full_vs_semantic": round(
            overhead_ratio(full["accuracy_top1"], sem["accuracy_top1"]), 3),
    }

    return {
        "arm_labels": _ARM_LABELS,
        "classification_full_corpus": classification,
        "classification_offline_subsample": offline,
        "ambiguity_boundary": ambiguity,
        "granule_lattice": lattice,
        "closed_loop": closed_loop,
        "closed_loop_sensitivity": sensitivity,
        "overhead": overhead,
        "slm_analysis": {
            "llama3.2_3b": _load("slm_analysis_llama32_3b.json"),
            "bonsai_27b": _load("slm_analysis_bonsai27b.json"),
        },
        "dataset": bds,
        "offline_protocol_observations": ab["offline_protocol"]["observations"],
    }
