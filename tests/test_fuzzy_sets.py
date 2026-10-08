"""Tests for Task 2.3 — rough/fuzzy approximations and boundary regions."""

from __future__ import annotations

import csv
import sys
from fractions import Fraction
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR  # noqa: E402
from gnsr.granular.behavior_table import CONDITION_ATTRS  # noqa: E402
from gnsr.granular.fuzzy_sets import (  # noqa: E402
    approximation_sizes,
    beta_sweep,
    boundary_region,
    lower_approximation,
    membership_table,
    record_verdicts,
    upper_approximation,
    verdict_summary,
)

TABLE = PROCESSED_DIR / "behavior_table.csv"


# --- rough membership (hand-checked) ----------------------------------------
def test_membership_is_granule_composition() -> None:
    rows = [
        {"f": "x", "d": "A"}, {"f": "x", "d": "A"},
        {"f": "y", "d": "A"}, {"f": "y", "d": "B"},
    ]
    m = membership_table(rows, ["f"], "d")
    assert m["A"][0] == Fraction(1, 1)      # granule 'x' is pure A
    assert m["A"][1] == Fraction(1, 1)
    assert m["A"][2] == Fraction(1, 2)      # granule 'y' is half A
    assert m["A"][3] == Fraction(1, 2)
    assert m["B"][2] == Fraction(1, 2)
    assert 0 not in m["B"]                  # granule 'x' has no B


def test_classic_approximations_at_beta_1() -> None:
    rows = [
        {"f": "x", "d": "A"}, {"f": "x", "d": "A"},
        {"f": "y", "d": "A"}, {"f": "y", "d": "B"},
    ]
    m = membership_table(rows, ["f"], "d")["A"]
    assert lower_approximation(m) == {0, 1}                 # pure granule only
    assert upper_approximation(m) == {0, 1, 2, 3}           # both granules touch A
    assert boundary_region(m) == {2, 3}


def test_beta_gt_half_is_enforced() -> None:
    m = {0: Fraction(1, 2)}
    with pytest.raises(ValueError):
        lower_approximation(m, Fraction(1, 2))
    with pytest.raises(ValueError):
        upper_approximation(m, Fraction(2, 5))
    # just above 1/2 is allowed
    lower_approximation(m, Fraction(3, 5))


def test_lower_subset_of_upper_across_valid_betas() -> None:
    rows = [
        {"f": "x", "d": "A"}, {"f": "x", "d": "A"}, {"f": "x", "d": "B"},
        {"f": "y", "d": "A"}, {"f": "y", "d": "B"}, {"f": "z", "d": "A"},
    ]
    m = membership_table(rows, ["f"], "d")["A"]
    for beta in (Fraction(1), Fraction(9, 10), Fraction(3, 4), Fraction(2, 3), Fraction(3, 5)):
        assert lower_approximation(m, beta) <= upper_approximation(m, beta), beta
        assert boundary_region(m, beta) == upper_approximation(m, beta) - lower_approximation(m, beta)


def test_approximation_sizes_consistency() -> None:
    rows = [{"f": "x", "d": "A"}, {"f": "x", "d": "B"}]
    s = approximation_sizes(membership_table(rows, ["f"], "d")["A"])
    assert s["lower"] == 0
    assert s["upper"] == 2
    assert s["boundary"] == 2


# --- record verdicts --------------------------------------------------------
def test_record_verdicts_certain_vs_ambiguous() -> None:
    rows = [
        {"f": "x", "d": "A"}, {"f": "x", "d": "A"},     # 0,1 certain A
        {"f": "y", "d": "A"}, {"f": "y", "d": "B"},     # 2,3 ambiguous
    ]
    v = record_verdicts(rows, membership_table(rows, ["f"], "d"))
    assert v[0]["certain"] and v[0]["n_candidates"] == 1 and v[0]["top"] == "A"
    assert not v[2]["certain"] and v[2]["n_candidates"] == 2
    s = verdict_summary(v)
    assert s["certain"] == 2 and s["ambiguous"] == 2


def test_single_candidate_implies_full_membership() -> None:
    """A granule cannot be 'mostly one target' while listing only that target."""
    rows = [{"f": "x", "d": "A"}, {"f": "x", "d": "A"}, {"f": "y", "d": "A"}, {"f": "y", "d": "B"}]
    for v in record_verdicts(rows, membership_table(rows, ["f"], "d")):
        if v["n_candidates"] == 1:
            assert v["top_mu"] == 1


# --- built artifacts --------------------------------------------------------
@pytest.fixture(scope="module")
def rows() -> list[dict]:
    if not TABLE.exists():
        pytest.skip("behavior_table.csv not built")
    with TABLE.open(encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def test_beta_sweep_is_monotone(rows) -> None:
    """Relaxing beta must grow the lower approximation and shrink the upper."""
    sweep = beta_sweep(rows, CONDITION_ATTRS, "technique_id")
    lowers = [s["lower_total"] for s in sweep]
    uppers = [s["upper_total"] for s in sweep]
    assert all(lowers[i] <= lowers[i + 1] for i in range(len(lowers) - 1)), lowers
    assert all(uppers[i] >= uppers[i + 1] for i in range(len(uppers) - 1)), uppers


def test_real_data_lower_subset_upper(rows) -> None:
    m = membership_table(rows, CONDITION_ATTRS, "technique_id")
    for target, mm in m.items():
        lo = lower_approximation(mm)
        up = upper_approximation(mm)
        assert lo <= up, target
