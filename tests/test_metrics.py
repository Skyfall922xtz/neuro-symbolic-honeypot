"""Tests for Task 4.5 metrics consolidation (pure functions + artifact integrity)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR
from gnsr.eval.metrics import (
    build_consolidated_metrics,
    f1_at_k,
    micro_prf,
    overhead_ratio,
    precision_at_k,
)


# ---------------------------------------------------------------------------
# Pure helpers
# ---------------------------------------------------------------------------
def test_precision_at_k_basic():
    assert abs(precision_at_k(0.4, 5) - 0.08) < 1e-12


def test_precision_at_k_zero_k():
    assert precision_at_k(0.4, 0) == 0.0


def test_f1_at_k_basic():
    # P=0.08, R=0.4 -> 2*0.08*0.4/(0.48) = 0.13333...
    assert abs(f1_at_k(0.4, 5) - 0.1333333333) < 1e-9


def test_f1_at_k_zero():
    assert f1_at_k(0.0, 5) == 0.0


def test_overhead_ratio_normal():
    assert overhead_ratio(10.0, 2.0) == 5.0


def test_overhead_ratio_zero_baseline_value_zero():
    assert overhead_ratio(0.0, 0.0) == 0.0


def test_overhead_ratio_zero_baseline_value_nonzero():
    assert overhead_ratio(5.0, 0.0) == float("inf")


def test_micro_prf_collapses_to_accuracy():
    assert micro_prf(0.2) == {"precision": 0.2, "recall": 0.2, "f1": 0.2}


# ---------------------------------------------------------------------------
# Builder + committed artifact
# ---------------------------------------------------------------------------
def test_build_consolidated_has_all_blocks():
    m = build_consolidated_metrics()
    for key in ("arm_labels", "classification_full_corpus",
                "classification_offline_subsample", "ambiguity_boundary",
                "granule_lattice", "closed_loop", "closed_loop_sensitivity",
                "overhead", "slm_analysis", "dataset"):
        assert key in m, f"missing {key}"


def test_classification_ordering_closed():
    cls = build_consolidated_metrics()["classification_full_corpus"]
    sem = cls["S"]["closed"]["accuracy_top1"]
    gran = cls["D"]["closed"]["accuracy_top1"]
    stat = cls["A"]["closed"]["accuracy_top1"]
    assert sem > gran > stat


def test_recall_at_k_non_decreasing():
    cls = build_consolidated_metrics()["classification_full_corpus"]
    for arm in cls:
        prev = -1.0
        for k in sorted(cls[arm]["closed"]["containment_at"], key=lambda x: int(x)):
            r = cls[arm]["closed"]["containment_at"][k]
            assert r >= prev - 1e-9
            prev = r


def test_ambiguity_in_range():
    amb = build_consolidated_metrics()["ambiguity_boundary"]
    assert 0.0 < amb["pct_certain"] < 1.0
    assert amb["pct_ambiguous"] > 0.5


def test_closed_loop_adaptive_claim():
    cl = build_consolidated_metrics()["closed_loop"]
    a = cl["granular adaptive"]
    s = cl["static (expose_system_inventory)"]
    o = cl["oracle (upper bound)"]
    assert a["mean_dwell_turns"] > s["mean_dwell_turns"]
    assert a["mean_dwell_turns"] < o["mean_dwell_turns"]


def test_sensitivity_robustness():
    sens = build_consolidated_metrics()["closed_loop_sensitivity"]
    assert sens
    for row in sens.values():
        assert row["granular adaptive"] > row["static (expose_system_inventory)"]


def test_builder_matches_committed_artifact():
    m = build_consolidated_metrics()
    path = PROCESSED_DIR / "metrics_consolidated.json"
    assert path.exists()
    committed = json.loads(path.read_text(encoding="utf-8"))
    # JSON object keys are always strings, so compare via re-serialisation rather than
    # the raw structures (the builder uses int keys for K in containment_at etc.).
    assert json.dumps(m, sort_keys=True) == json.dumps(committed, sort_keys=True)
