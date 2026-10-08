"""Tests for Task 2.2 — behavioural granules."""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR  # noqa: E402
from gnsr.granular.behavior_table import CONDITION_ATTRS  # noqa: E402
from gnsr.granular.granules import (  # noqa: E402
    Granule,
    build_granules,
    granule_summary,
    load_technique_tactics,
    tactic_coherence,
)

TABLE = PROCESSED_DIR / "behavior_table.csv"
GRANULES = PROCESSED_DIR / "granules.json"


# --- Granule properties (hand-checked) --------------------------------------
def test_granule_purity_and_certainty() -> None:
    pure = Granule(attrs=("a",), members=[0, 1, 2], decision_profile={"X": 3})
    assert pure.purity == 1.0
    assert pure.is_certain
    assert pure.dominant == "X"
    assert pure.candidates == ["X"]

    mixed = Granule(attrs=("a",), members=[0, 1, 2, 3], decision_profile={"X": 3, "Y": 1})
    assert mixed.purity == 0.75
    assert not mixed.is_certain
    assert mixed.dominant == "X"
    assert mixed.candidates == ["X", "Y"]


def test_granule_dominant_breaks_ties_deterministically() -> None:
    g = Granule(attrs=("a",), members=[0, 1], decision_profile={"Y": 1, "X": 1})
    assert g.dominant == "X"   # ties resolved by key, not dict order


# --- build_granules ---------------------------------------------------------
def test_build_granules_partitions_the_universe() -> None:
    rows = [
        {"f": "x", "d": "A"}, {"f": "x", "d": "A"},
        {"f": "y", "d": "B"}, {"f": "z", "d": "A"},
    ]
    gs = build_granules(rows, ["f"], "d")
    assert sum(g.size for g in gs) == len(rows)
    seen = sorted(i for g in gs for i in g.members)
    assert seen == [0, 1, 2, 3]                      # exact partition, no overlap
    by_key = {tuple(rows[i][a] for a in g.attrs): g for g in gs for i in g.members[:1]}
    assert by_key[("x",)].purity == 1.0
    assert by_key[("y",)].is_certain


def test_granule_summary_counts() -> None:
    gs = [
        Granule(("a",), [0, 1], {"X": 2}),
        Granule(("a",), [2], {"Y": 1}),
        Granule(("a",), [3, 4], {"X": 1, "Y": 1}),
    ]
    s = granule_summary(gs)
    assert s["granules"] == 3
    assert s["certain_granules"] == 2
    assert s["ambiguous_granules"] == 1
    assert s["records_in_certain"] == 3
    assert s["singleton_granules"] == 1


# --- tactic_coherence (synthetic KG) ----------------------------------------
def test_tactic_coherence_separates_certain_multitactic_from_ambiguity() -> None:
    # technique T1 is legitimately in two tactics; a CERTAIN granule on it is NOT ambiguity
    certain = Granule(("a",), [0, 1], {"T1": 2})
    ambiguous = Granule(("a",), [2, 3], {"T1": 1, "T2": 1})
    mapping = {"T1": {"stealth", "privilege-escalation"}, "T2": {"execution"}}

    c = tactic_coherence([certain, ambiguous], mapping)
    assert c["certain_multi_tactic"] == 1        # certain, but technique spans 2 tactics
    assert c["certain_single_tactic"] == 0
    assert c["ambiguous_multi_tactic"] == 1      # genuine cross-goal ambiguity
    assert c["ambiguous_single_tactic"] == 0
    assert c["unresolved"] == 0
    assert len(c["cross_goal_ambiguous"]) == 1


def test_tactic_coherence_flags_unresolved() -> None:
    c = tactic_coherence([Granule(("a",), [0], {"T_UNKNOWN": 1})], {})
    assert c["unresolved"] == 1
    assert c["cross_goal_ambiguous"] == []


# --- built artifacts --------------------------------------------------------
@pytest.fixture(scope="module")
def rows() -> list[dict]:
    if not TABLE.exists():
        pytest.skip("behavior_table.csv not built")
    with TABLE.open(encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


@pytest.fixture(scope="module")
def payload() -> dict:
    if not GRANULES.exists():
        pytest.skip("granules.json not built; run scripts/16_build_granules.py")
    return json.loads(GRANULES.read_text(encoding="utf-8"))


def test_multi_granularity_is_monotone(rows) -> None:
    """Refining attributes must not decrease granule count or mean purity."""
    levels = [
        ["binary_family"],
        ["binary_family", "platform_group"],
        ["binary_family", "platform_group", "executor", "elevation_required"],
        CONDITION_ATTRS[:7],
        CONDITION_ATTRS,
    ]
    prev_n, prev_purity = 0, -1.0
    for attrs in levels:
        s = granule_summary(build_granules(rows, attrs, "technique_id"))
        assert s["granules"] >= prev_n
        assert s["mean_purity"] >= prev_purity - 1e-9
        prev_n, prev_purity = s["granules"], s["mean_purity"]


def test_granules_json_levels_cover_universe(payload, rows) -> None:
    for name, lvl in payload["levels"].items():
        total = sum(g["size"] for g in lvl["granules"])
        assert total == len(rows), f"{name} covers {total} of {len(rows)}"


def test_granule_profiles_are_internally_consistent(payload) -> None:
    for lvl in payload["levels"].values():
        for g in lvl["granules"]:
            assert sum(g["decision_profile"].values()) == g["size"]
            assert g["is_certain"] == (len(g["decision_profile"]) == 1)
            assert 0.0 < g["purity"] <= 1.0


def test_all_techniques_resolve_to_a_tactic(payload, rows) -> None:
    """Every candidate technique in the granule set must exist in the ATT&CK KG."""
    edges = json.loads((PROCESSED_DIR / "attack_edges.json").read_text(encoding="utf-8"))
    mapping = load_technique_tactics(edges, {})
    full = payload["levels"]["L5 full condition set"]["granules"]
    unresolved = [t for g in full for t in g["candidates"] if t not in mapping]
    assert not unresolved, f"techniques with no tactic: {sorted(set(unresolved))[:5]}"
