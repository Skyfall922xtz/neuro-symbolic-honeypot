"""Task 3.3 — tests for the granular + knowledge-graph reasoning engine.

Toy tables are hand-built so the expected similarity / membership values are known by hand,
not read back out of the same code that produced them.
"""

from __future__ import annotations

import sys
from fractions import Fraction
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.granular.behavior_table import CONDITION_ATTRS  # noqa: E402
from gnsr.reasoning.granular_engine import (  # noqa: E402
    KnowledgeGraphView,
    ReferenceIndex,
    attribute_weights,
    classify,
    fuse,
    rerank_with_kg,
    score_granules,
    symbolic_evidence,
    tactic_consistency,
    verdict_from_scores,
)

PROCESSED_DIR = Path(__file__).resolve().parents[1] / "data" / "processed"


def _base(family: str, tech: str) -> dict:
    return {
        "technique_id": tech,
        "binary_family": family,
        "platform_group": "linux",
        "executor": "sh",
        "elevation_required": "False",
        "has_network": "False",
        "has_pipe_or_redirect": "False",
        "has_path": "False",
        "command_length_bucket": "short",
        "arg_count_bucket": "0",
    }


@pytest.fixture
def toy_rows() -> list[dict]:
    # two identical 'discovery' rows and two identical 'execution' rows -> two pure
    # granules of size 2, so neither is a singleton fingerprint
    return [
        _base("discovery", "T1018"),
        _base("discovery", "T1018"),
        _base("execution", "T1059"),
        _base("execution", "T1059"),
    ]


@pytest.fixture
def toy_ref(toy_rows) -> ReferenceIndex:
    return ReferenceIndex.build(toy_rows, CONDITION_ATTRS, "technique_id")


# ---------------------------------------------------------------------------
# similarity
# ---------------------------------------------------------------------------
def test_identical_vector_has_similarity_one(toy_ref) -> None:
    key = toy_ref.key_of(0)
    assert toy_ref.similarity(key, 0) == Fraction(1)


def test_similarity_is_zero_for_disjoint_vector(toy_ref) -> None:
    other = {a: "__nope__" for a in CONDITION_ATTRS}
    assert toy_ref.similarity(other, 0) == Fraction(0)


def test_similarity_is_weighted_not_uniform(toy_ref) -> None:
    """Flipping the heaviest attribute must cost more than flipping the lightest."""
    key = dict(toy_ref.key_of(0))
    heaviest = max(toy_ref.weights, key=lambda a: toy_ref.weights[a])
    lightest = min(toy_ref.weights, key=lambda a: toy_ref.weights[a])

    flipped_heavy = dict(key, **{heaviest: "__x__"})
    flipped_light = dict(key, **{lightest: "__x__"})

    assert toy_ref.similarity(flipped_heavy, 0) < toy_ref.similarity(flipped_light, 0)


def test_similarity_in_unit_interval(toy_ref) -> None:
    key = dict(toy_ref.key_of(0))
    key["executor"] = "__x__"
    s = toy_ref.similarity(key, 0)
    assert Fraction(0) <= s <= Fraction(1)


# ---------------------------------------------------------------------------
# weights
# ---------------------------------------------------------------------------
def test_weights_are_positive(toy_rows) -> None:
    w = attribute_weights(toy_rows, CONDITION_ATTRS, "technique_id")
    assert set(w) == set(CONDITION_ATTRS)
    assert all(v > 0 for v in w.values())


# ---------------------------------------------------------------------------
# classify
# ---------------------------------------------------------------------------
def test_exact_match_to_pure_granule_is_certain(toy_ref) -> None:
    v = classify(toy_ref.key_of(0), toy_ref)
    assert v.verdict == "certain"
    assert v.top[0] == "T1018"
    assert v.confidence == Fraction(1)


def test_unknown_when_nothing_clears_the_floor(toy_ref) -> None:
    v = classify({a: "__nope__" for a in CONDITION_ATTRS}, toy_ref)
    assert v.verdict == "unknown"
    assert v.upper == []


def test_singleton_granules_are_not_used_as_evidence() -> None:
    rows = [
        _base("discovery", "T1018"),                       # singleton granule
        _base("execution", "T1059"),
        _base("execution", "T1059"),
    ]
    ref = ReferenceIndex.build(rows, CONDITION_ATTRS, "technique_id")
    # classify the DISCOVERY vector. Its only granule is the excluded singleton, so the
    # evidence pool is empty and the layer must NOT assert T1018 at mu = 1.
    v = classify(_base("discovery", "T1018"), ref)
    assert v.memberships.get("T1018", Fraction(0)) == Fraction(0)
    assert v.verdict != "certain"

    # control: the size-2 execution granule IS eligible, so the same machinery does
    # produce a confident verdict when the evidence granule is not a fingerprint
    v2 = classify(_base("execution", "T1059"), ref)
    assert v2.verdict == "certain"
    assert v2.top[0] == "T1059"


def test_upper_contains_lower(toy_ref) -> None:
    v = classify(toy_ref.key_of(0), toy_ref)
    assert set(v.lower) <= set(v.upper)


def test_possibility_is_at_least_consensus(toy_ref) -> None:
    """max-product >= similarity-weighted average, by construction."""
    v = classify(toy_ref.key_of(0), toy_ref)
    for t, mu in v.memberships.items():
        assert mu >= v.consensus[t] - Fraction(1, 10**9)


def test_memberships_sum_to_at_least_one_for_possibility(toy_ref) -> None:
    v = classify(toy_ref.key_of(0), toy_ref)
    assert sum(v.memberships.values()) >= Fraction(1)


def test_classify_is_deterministic(toy_ref) -> None:
    a = classify(toy_ref.key_of(0), toy_ref)
    b = classify(toy_ref.key_of(0), toy_ref)
    assert a.ranked == b.ranked
    assert a.verdict == b.verdict


def test_score_then_verdict_matches_classify(toy_ref) -> None:
    vec = toy_ref.key_of(0)
    direct = classify(vec, toy_ref)
    staged = verdict_from_scores(vec, score_granules(vec, toy_ref), toy_ref)
    assert direct.ranked == staged.ranked


# ---------------------------------------------------------------------------
# fusion
# ---------------------------------------------------------------------------
class _P:
    def __init__(self, tid, conf):
        self.technique_id = tid
        self.confidence = conf

    def as_dict(self):
        return {"technique_id": self.technique_id, "confidence": self.confidence}


def test_fusion_keeps_techniques_the_model_did_not_rank(toy_ref) -> None:
    v = classify(toy_ref.key_of(0), toy_ref)
    fused = fuse(v, [_P("T9999", 0.9)])          # model invents an unrelated id
    ids = {r["technique_id"] for r in fused}
    assert "T1018" in ids                        # granular candidate survives
    assert "T9999" in ids                        # model candidate survives


def test_fusion_alpha_one_is_pure_granular(toy_ref) -> None:
    v = classify(toy_ref.key_of(0), toy_ref)
    fused = fuse(v, [_P("T1059", 1.0)], alpha=Fraction(1))
    top = fused[0]
    assert top["technique_id"] == "T1018"
    assert top["model"] == 1.0 or top["model"] == 0.0   # score is granular-only


def test_fusion_scores_are_bounded(toy_ref) -> None:
    v = classify(toy_ref.key_of(0), toy_ref)
    for r in fuse(v, [_P("T1059", 1.0)]):
        assert 0.0 <= r["score"] <= 1.0


# ---------------------------------------------------------------------------
# knowledge-graph enrichment (requires the Task 1.1 artifacts)
# ---------------------------------------------------------------------------
@pytest.fixture(scope="module")
def kg() -> KnowledgeGraphView:
    if not (PROCESSED_DIR / "attack_edges.json").exists():
        pytest.skip("ATT&CK artifacts missing")
    return KnowledgeGraphView.load(PROCESSED_DIR)


def test_kg_resolves_technique_names_and_tactics(kg) -> None:
    assert kg.name("T1059") is not None
    assert kg.tactics("T1059")                     # at least one tactic


def test_kg_knows_mitigations_for_a_mitigated_technique(kg) -> None:
    assert kg.mitigations("T1003")                 # credential dumping is mitigated


def test_kg_knows_subtechnique_parents(kg) -> None:
    assert kg.parent("T1055.011") == "T1055"


def test_symbolic_evidence_attaches_tactics_and_mitigations(toy_ref, kg) -> None:
    v = classify(toy_ref.key_of(0), toy_ref, kg)
    ev = symbolic_evidence(v, kg)
    assert ev["techniques"]
    assert ev["focus"]
    assert set(ev["techniques"][0]["tactics"]) == kg.tactics(ev["techniques"][0]["technique_id"])


# ---------------------------------------------------------------------------
# Task 4.0 — symbolic re-rank (this is what makes a "+KG" arm exist at all)
# ---------------------------------------------------------------------------
from gnsr.reasoning.granular_engine import GranularVerdict  # noqa: E402


def _verdict(memberships: dict, tactics: dict) -> GranularVerdict:
    return GranularVerdict(command="x", vector={}, verdict="ambiguous",
                           memberships=memberships, tactics=tactics)


def _kg_with(tactics: dict) -> KnowledgeGraphView:
    return KnowledgeGraphView(technique_tactics=tactics)


def test_tactic_consistency_normalises_to_one() -> None:
    v = _verdict({"T1": Fraction(1)}, {"discovery": Fraction(3, 4), "impact": Fraction(1, 4)})
    dist = tactic_consistency(v, _kg_with({}))
    assert dist == {"discovery": Fraction(3, 4), "impact": Fraction(1, 4)}
    assert sum(dist.values()) == 1


def test_tactic_consistency_is_empty_without_tactic_mass() -> None:
    assert tactic_consistency(_verdict({"T1": Fraction(1)}, {}), _kg_with({})) == {}


def test_symbolic_rerank_promotes_the_tactic_consistent_candidate() -> None:
    # T_B leads on raw membership, but T_A owns the tactic the evidence favours
    v = _verdict({"T_B": Fraction(11, 20), "T_A": Fraction(1, 2)},
                 {"discovery": Fraction(3, 4), "impact": Fraction(1, 4)})
    kg = _kg_with({"T_A": {"discovery"}, "T_B": {"impact"}})
    assert [t for t, _ in v.ranked] == ["T_B", "T_A"]
    assert [t for t, _ in rerank_with_kg(v, kg)][0] == "T_A"


def test_symbolic_rerank_is_bounded_so_a_weak_signal_cannot_flip_a_clear_lead() -> None:
    v = _verdict({"T_B": Fraction(9, 10), "T_A": Fraction(1, 10)},
                 {"discovery": Fraction(1), "impact": Fraction(0)})
    kg = _kg_with({"T_A": {"discovery"}, "T_B": {"impact"}})
    assert [t for t, _ in rerank_with_kg(v, kg)][0] == "T_B"


def test_symbolic_rerank_leaves_unmapped_candidates_untouched() -> None:
    v = _verdict({"T_A": Fraction(1, 2), "T_Z": Fraction(1, 2)},
                 {"discovery": Fraction(1)})
    kg = _kg_with({"T_A": {"discovery"}})          # T_Z has no tactic in the KG
    order = [t for t, _ in rerank_with_kg(v, kg)]
    assert order[0] == "T_A"
    # T_Z keeps its raw score, so it is not silently penalised for missing KG data
    assert dict(rerank_with_kg(v, kg))["T_Z"] == Fraction(1, 2)


def test_symbolic_rerank_without_tactics_is_a_no_op() -> None:
    v = _verdict({"T_A": Fraction(1, 2), "T_B": Fraction(1, 2)}, {})
    assert [t for t, _ in rerank_with_kg(v, _kg_with({}))] == [t for t, _ in v.ranked]
