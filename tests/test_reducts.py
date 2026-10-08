"""Tests for Task 2.4 — attribute reduction."""

from __future__ import annotations

import csv
import json
import sys
from fractions import Fraction
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR  # noqa: E402
from gnsr.granular.behavior_table import CONDITION_ATTRS  # noqa: E402
from gnsr.granular.reducts import (  # noqa: E402
    approximate_reducts,
    attribute_ranking,
    backward_elimination,
    best_subset_by_size,
    evaluate_subset,
)
from gnsr.granular.rough_sets import gamma  # noqa: E402

TABLE = PROCESSED_DIR / "behavior_table.csv"
REDUCTION = PROCESSED_DIR / "attribute_reduction.json"

# toy: 'a' alone separates the classes perfectly, 'b' is useless
TOY = [
    {"a": 1, "b": 1, "d": "A"},
    {"a": 1, "b": 2, "d": "A"},
    {"a": 2, "b": 1, "d": "B"},
    {"a": 2, "b": 2, "d": "B"},
]


def test_gamma_baseline_toy() -> None:
    assert gamma(TOY, ["a", "b"], "d") == Fraction(1)
    assert gamma(TOY, ["a"], "d") == Fraction(1)
    assert gamma(TOY, ["b"], "d") == Fraction(0)


def test_classical_reduct_is_minimal_toy() -> None:
    reds = approximate_reducts(TOY, ["a", "b"], "d", Fraction(0))
    assert reds == [frozenset({"a"})]


def test_approximate_reduct_widens_with_epsilon_toy() -> None:
    # epsilon = 1/2 lets the useless single attribute {b} (gamma 0) qualify? No:
    # gamma(C)=1, target = 1/2, gamma({b}) = 0 < 1/2, so still only {a}.
    reds = approximate_reducts(TOY, ["a", "b"], "d", Fraction(1, 2))
    assert frozenset({"a"}) in reds
    assert frozenset({"b"}) not in reds
    # a large enough epsilon admits the useless subset too
    reds_big = approximate_reducts(TOY, ["a", "b"], "d", Fraction(1))
    assert frozenset({"b"}) in reds_big


def test_backward_elimination_drops_the_useless_attribute_first() -> None:
    curve = backward_elimination(TOY, ["a", "b"], "d")
    assert curve[0]["n_attrs"] == 2
    assert curve[1]["removed"] == "b"          # dropping 'b' costs nothing
    assert curve[1]["gamma"] == Fraction(1)


def test_best_subset_by_size_toy() -> None:
    by_size = best_subset_by_size(TOY, ["a", "b"], "d")
    assert [s["size"] for s in by_size] == [1, 2]
    assert by_size[0]["attrs"] == ["a"]        # size 1 -> the useful attribute
    assert by_size[0]["gamma"] == Fraction(1)
    assert by_size[1]["gamma"] == Fraction(1)


def test_attribute_ranking_toy() -> None:
    rank = attribute_ranking(TOY, ["a", "b"], "d")
    assert rank[0]["attribute"] == "a"
    assert rank[0]["gamma_loss"] == Fraction(1)
    assert rank[1]["gamma_loss"] == Fraction(0)


def test_max_attrs_guard() -> None:
    with pytest.raises(ValueError):
        approximate_reducts(TOY, ["a", "b"], "d", Fraction(0), max_attrs=1)
    with pytest.raises(ValueError):
        best_subset_by_size(TOY, ["a", "b"], "d", max_attrs=1)


def test_evaluate_subset_profile() -> None:
    prof = evaluate_subset(TOY, ["a"], "d")
    assert prof["n_attrs"] == 1
    assert prof["gamma"] == Fraction(1)
    assert prof["pct_certain"] == 1.0


# --- real data --------------------------------------------------------------
@pytest.fixture(scope="module")
def rows() -> list[dict]:
    if not TABLE.exists():
        pytest.skip("behavior_table.csv not built")
    with TABLE.open(encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


@pytest.fixture(scope="module")
def reduction() -> dict:
    if not REDUCTION.exists():
        pytest.skip("attribute_reduction.json not built")
    return json.loads(REDUCTION.read_text(encoding="utf-8"))


def test_no_redundant_attributes_in_real_data(rows) -> None:
    """Every attribute must carry real information (the Task 2.1 finding)."""
    rank = attribute_ranking(rows, CONDITION_ATTRS, "technique_id")
    assert all(r["gamma_loss"] > 0 for r in rank), \
        [r["attribute"] for r in rank if r["gamma_loss"] == 0]


def test_best_subset_gamma_is_monotone_in_size(rows) -> None:
    by_size = best_subset_by_size(rows, CONDITION_ATTRS, "technique_id")
    gammas = [s["gamma"] for s in by_size]
    assert all(gammas[i] <= gammas[i + 1] for i in range(len(gammas) - 1)), gammas


def test_greedy_never_beats_the_exhaustive_optimum(reduction) -> None:
    for g in reduction["greedy_vs_best"]:
        assert Fraction(g["greedy_gamma"]) <= Fraction(g["best_gamma"]), g


def test_full_set_is_the_only_classical_reduct(reduction) -> None:
    classical = reduction["approximate_reducts"]["0"]
    assert classical == [sorted(CONDITION_ATTRS)]
