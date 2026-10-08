"""Tests for Phase 2 — Rough Set core.

Includes hand-checkable toy tables where every answer is derived by hand, plus
invariants on the real behaviour subset.
"""

from __future__ import annotations

import csv
import sys
from fractions import Fraction
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR  # noqa: E402
from gnsr.granular.rough_sets import (  # noqa: E402
    boundary_region,
    core,
    gamma,
    indiscernibility_classes,
    lower_approximation,
    positive_region,
    reducts,
    significance,
    upper_approximation,
)

# --- toy table 1: hand-checked ambiguity -----------------------------------
# attrs ['a'] : classes {1,2}(yes,no) and {3,4}(yes,no) -> nothing certain
# attrs ['a','b'] : classes {1,2}, {3}, {4} -> {3} is pure 'yes'
TOY1 = [
    {"id": "x1", "a": 1, "b": 0, "d": "yes"},
    {"id": "x2", "a": 1, "b": 0, "d": "no"},
    {"id": "x3", "a": 2, "b": 0, "d": "yes"},
    {"id": "x4", "a": 2, "b": 1, "d": "no"},
]

# --- toy table 2: 'a' alone is a reduct, 'b' alone is useless ---------------
TOY2 = [
    {"id": "x1", "a": 1, "b": 1, "d": "yes"},
    {"id": "x2", "a": 1, "b": 2, "d": "yes"},
    {"id": "x3", "a": 2, "b": 1, "d": "no"},
    {"id": "x4", "a": 2, "b": 2, "d": "no"},
]


def test_indiscernibility_partition_toy1() -> None:
    cls = sorted(sorted(c) for c in indiscernibility_classes(TOY1, ["a"]))
    assert cls == [[0, 1], [2, 3]]
    cls2 = sorted(sorted(c) for c in indiscernibility_classes(TOY1, ["a", "b"]))
    assert cls2 == [[0, 1], [2], [3]]


def test_approximations_toy1() -> None:
    # attrs ['a']: no class is pure -> lower empty, upper everything
    assert lower_approximation(TOY1, ["a"], "d", "yes") == set()
    assert upper_approximation(TOY1, ["a"], "d", "yes") == {0, 1, 2, 3}
    assert boundary_region(TOY1, ["a"], "d", "yes") == {0, 1, 2, 3}
    assert gamma(TOY1, ["a"], "d") == Fraction(0, 1)

    # attrs ['a','b']: class {2} is pure 'yes'
    assert lower_approximation(TOY1, ["a", "b"], "d", "yes") == {2}
    assert upper_approximation(TOY1, ["a", "b"], "d", "yes") == {0, 1, 2}
    assert boundary_region(TOY1, ["a", "b"], "d", "yes") == {0, 1}
    assert positive_region(TOY1, ["a", "b"], "d") == {2, 3}
    assert gamma(TOY1, ["a", "b"], "d") == Fraction(1, 2)


def test_reducts_and_core_toy2() -> None:
    # both attrs -> all singletons -> gamma 1
    assert gamma(TOY2, ["a", "b"], "d") == Fraction(1, 1)
    # 'a' alone separates yes/no perfectly; 'b' alone does not
    assert gamma(TOY2, ["a"], "d") == Fraction(1, 1)
    assert gamma(TOY2, ["b"], "d") == Fraction(0, 1)
    assert reducts(TOY2, ["a", "b"], "d") == [frozenset({"a"})]
    assert core(TOY2, ["a", "b"], "d") == {"a"}


def test_significance_toy2() -> None:
    # gamma([a,b])=1, gamma([b])=0, gamma([a])=1
    # dropping 'a' loses 1.0 ; dropping 'b' loses 0.0
    sig = significance(TOY2, ["a", "b"], "d")
    assert sig["a"] == Fraction(1, 1)
    assert sig["b"] == Fraction(0, 1)


# --- invariants on the real subset -----------------------------------------
@pytest.fixture(scope="module")
def subset() -> list[dict]:
    path = PROCESSED_DIR / "behavior_dataset.csv"
    if not path.exists():
        pytest.skip("behavior_dataset.csv not built")
    with path.open(encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    # same subset rule as scripts/12
    counts: dict[str, int] = {}
    for r in rows:
        counts[r["technique_id"]] = counts.get(r["technique_id"], 0) + 1
    top = sorted(counts, key=lambda t: (-counts[t], t))[:6]
    out = []
    for t in top:
        picked = sorted((r for r in rows if r["technique_id"] == t),
                        key=lambda r: (r["test_guid"] or "", r["test_name"] or ""))
        out.extend(picked[:10])
    return out


ATTRS = ["executor", "platform", "elevation_required", "has_network",
         "has_pipe_or_redirect", "has_path", "command_length_bucket"]


def test_lower_subset_of_upper(subset) -> None:
    for target in {r["technique_id"] for r in subset}:
        lo = lower_approximation(subset, ATTRS, "technique_id", target)
        up = upper_approximation(subset, ATTRS, "technique_id", target)
        assert lo <= up


def test_positive_region_subset_of_universe(subset) -> None:
    pos = positive_region(subset, ATTRS, "technique_id")
    assert pos <= set(range(len(subset)))
    assert 0 < len(pos) < len(subset)   # genuinely partial -> real ambiguity


def test_reduct_preserves_gamma_and_core_in_every_reduct(subset) -> None:
    full = gamma(subset, ATTRS, "technique_id")
    reds = reducts(subset, ATTRS, "technique_id")
    assert reds, "expected at least one reduct"
    for r in reds:
        assert gamma(subset, sorted(r), "technique_id") == full
    c = core(subset, ATTRS, "technique_id")
    for r in reds:
        assert c <= set(r)


def test_boundary_equals_upper_minus_lower(subset) -> None:
    for target in {r["technique_id"] for r in subset}:
        bn = boundary_region(subset, ATTRS, "technique_id", target)
        lo = lower_approximation(subset, ATTRS, "technique_id", target)
        up = upper_approximation(subset, ATTRS, "technique_id", target)
        assert bn == up - lo
