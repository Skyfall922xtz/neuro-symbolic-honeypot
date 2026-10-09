"""Task 4.1 — tests for the deterministic replay harness."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.eval.replay import (  # noqa: E402
    DEFAULT_BUDGETS,
    GranularConfig,
    GranularKGConfig,
    MajorityConfig,
    Prediction,
    ReplayObservation,
    ReplaySession,
    _prf,
    build_sessions,
    load_sessions,
    restrict,
    run_harness,
    save_sessions,
    subsample_sessions,
)


def _row(tech: str, family: str = "discovery", cmd: str = "whoami") -> dict:
    return {
        "technique_id": tech,
        "command": cmd,
        "binary_family": family,
        "platform_group": "unix",
        "executor": "sh",
        "elevation_required": "False",
        "has_network": "False",
        "has_pipe_or_redirect": "False",
        "has_path": "False",
        "command_length_bucket": "short",
        "arg_count_bucket": "0",
    }


# ---------------------------------------------------------------------------
# session construction
# ---------------------------------------------------------------------------
def test_sessions_group_by_technique() -> None:
    rows = [_row("T1003"), _row("T1003"), _row("T1059")]
    sessions = build_sessions(rows)
    assert [s.technique_id for s in sessions] == ["T1003", "T1059"]
    assert [len(s) for s in sessions] == [2, 1]


def test_session_order_is_deterministic() -> None:
    rows = [_row("T1059"), _row("T1003"), _row("T1082")]
    a = build_sessions(rows)
    b = build_sessions(list(reversed(rows)))
    assert [s.technique_id for s in a] == [s.technique_id for s in b]


def test_session_length_cap() -> None:
    rows = [_row("T1003") for _ in range(20)]
    assert len(build_sessions(rows, limit_per_technique=5)[0]) == 5


def test_min_observations_filters() -> None:
    rows = [_row("T1003"), _row("T1059"), _row("T1059")]
    sessions = build_sessions(rows, min_observations=2)
    assert [s.technique_id for s in sessions] == ["T1059"]


def test_observations_carry_the_session_technique() -> None:
    sessions = build_sessions([_row("T1003"), _row("T1003")])
    assert all(o.technique_id == "T1003" for o in sessions[0].observations)


# ---------------------------------------------------------------------------
# REGRESSION: the artifact must be self-sufficient
# ---------------------------------------------------------------------------
def test_save_load_round_trip_preserves_feature_rows(tmp_path: Path) -> None:
    """The bug this guards: the saved artifact dropped `row`, so a reloaded session had
    no features and the harness returned ZERO predictions instead of failing loudly."""
    sessions = build_sessions([_row("T1003"), _row("T1059", family="execution")])
    path = tmp_path / "s.json"
    save_sessions(sessions, path)
    loaded = load_sessions(path)

    assert [s.as_dict() for s in loaded] == [s.as_dict() for s in sessions]
    assert loaded[0].observations[0].row.get("binary_family") == "discovery"
    assert loaded[1].observations[0].row.get("binary_family") == "execution"


def test_saved_artifact_contains_rows_on_disk(tmp_path: Path) -> None:
    path = tmp_path / "s.json"
    save_sessions(build_sessions([_row("T1003")]), path)
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload["sessions"][0]["observations"][0]["row"]["binary_family"] == "discovery"


# ---------------------------------------------------------------------------
# configs
# ---------------------------------------------------------------------------
def test_majority_config_learns_the_most_frequent() -> None:
    cfg = MajorityConfig()
    cfg.prepare([_row("T1"), _row("T1"), _row("T2")])
    assert cfg.majority == "T1"
    p = cfg.predict(ReplayObservation("s", 0, "x", "T2"))
    assert p.top1 == "T1"
    assert p.candidate_set == ["T1"]


def test_majority_config_is_constant_across_observations() -> None:
    cfg = MajorityConfig()
    cfg.prepare([_row("T1"), _row("T2")])
    a = cfg.predict(ReplayObservation("s", 0, "a", "T1"))
    b = cfg.predict(ReplayObservation("s", 1, "b", "T2"))
    assert a.top1 == b.top1


# ---------------------------------------------------------------------------
# metrics
# ---------------------------------------------------------------------------
def test_prf_perfect_prediction() -> None:
    m = _prf(["T1", "T2"], ["T1", "T2"])
    assert m["precision"] == 1.0 and m["recall"] == 1.0 and m["f1"] == 1.0


def test_prf_all_wrong() -> None:
    m = _prf(["T2", "T1"], ["T1", "T2"])
    assert m["f1"] == 0.0


def test_prf_empty_is_zero() -> None:
    assert _prf([], []) == {"precision": 0.0, "recall": 0.0, "f1": 0.0}


def test_run_harness_counts_every_observation() -> None:
    sessions = [ReplaySession("s1", "T1", [
        ReplayObservation("s1", 0, "a", "T1", row=_row("T1")),
        ReplayObservation("s1", 1, "b", "T1", row=_row("T1")),
    ])]
    res = run_harness(sessions, MajorityConfig(), [_row("T1"), _row("T2")])
    assert res["observations"] == 2
    assert res["sessions"] == 1


def test_run_harness_metrics_are_in_range() -> None:
    sessions = build_sessions([_row("T1"), _row("T2")])
    res = run_harness(sessions, MajorityConfig(), [_row("T1"), _row("T2")])
    for key in ("top1", "top3", "containment", "precision", "recall", "f1"):
        assert 0.0 <= res[key] <= 1.0, key


def test_run_harness_uses_ranked_lists_for_top3() -> None:
    class _Fixed(MajorityConfig):
        def predict(self, observation):
            return Prediction(top1="T9", ranked=["T9", "T8", "T2", "T1"], candidate_set=["T1"])

    sessions = [ReplaySession("s", "T2", [ReplayObservation("s", 0, "c", "T2", row=_row("T2"))])]
    res = run_harness(sessions, _Fixed(), [_row("T2")])
    assert res["top1"] == 0.0
    assert res["top3"] == 1.0         # T2 is third in the ranked list
    assert res["containment"] == 0.0  # candidate set is ["T1"]; truth is T2


# ---------------------------------------------------------------------------
# Task 4.0 — matched budgets and closed label space (ablation prerequisites)
# ---------------------------------------------------------------------------
def test_restrict_confines_prediction_to_label_space() -> None:
    p = Prediction(top1="T9", ranked=["T9", "T1", "T2"], candidate_set=["T9", "T1"])
    r = restrict(p, {"T1", "T2"})
    assert r.top1 == "T1"                  # falls back to the best allowed hypothesis
    assert r.ranked == ["T1", "T2"]
    assert r.candidate_set == ["T1"]
    assert p.top1 == "T9"                  # the input is not mutated


def test_restrict_none_is_identity() -> None:
    p = Prediction(top1="T9", ranked=["T9"], candidate_set=["T9"])
    assert restrict(p, None) is p


def test_restrict_can_silence_an_arm_with_nothing_left() -> None:
    p = Prediction(top1="T9", ranked=["T9"], candidate_set=["T9"])
    r = restrict(p, {"T1"})
    assert r.top1 is None and r.ranked == []


def test_containment_at_is_computed_on_ranked_lists() -> None:
    class _Fixed(MajorityConfig):
        def predict(self, observation):
            return Prediction(top1="T9", ranked=["T9", "T8", "T2"], candidate_set=["T9"])

    sessions = [ReplaySession("s", "T2", [ReplayObservation("s", 0, "c", "T2", row=_row("T2"))])]
    res = run_harness(sessions, _Fixed(), [_row("T2")], budgets=(1, 3, 5))
    assert res["containment_at"][1] == 0.0    # T2 is not first
    assert res["containment_at"][3] == 1.0    # T2 is third
    assert res["containment_at"][5] == 1.0    # budget larger than the list is fine


def test_containment_at_is_monotone_in_budget() -> None:
    sessions = build_sessions([_row("T1"), _row("T2"), _row("T3")])
    res = run_harness(sessions, MajorityConfig(), [_row("T1"), _row("T2"), _row("T3")])
    ks = sorted(DEFAULT_BUDGETS)
    vals = [res["containment_at"][k] for k in ks]
    assert vals == sorted(vals)


def test_default_budgets_are_exposed() -> None:
    assert DEFAULT_BUDGETS == (1, 3, 5, 10, 20, 50)


def test_label_space_changes_the_scored_result() -> None:
    """Closed vocabulary is not cosmetic: it removes out-of-vocabulary hypotheses."""
    class _Fixed(MajorityConfig):
        def predict(self, observation):
            return Prediction(top1="T9", ranked=["T9", "T1"], candidate_set=["T9"])

    sessions = [ReplaySession("s", "T1", [ReplayObservation("s", 0, "c", "T1", row=_row("T1"))])]
    open_res = run_harness(sessions, _Fixed(), [_row("T1")], label_space=None)
    closed_res = run_harness(sessions, _Fixed(), [_row("T1")], label_space={"T1"})
    assert open_res["top1"] == 0.0            # T9 is out of vocabulary but still answered
    assert closed_res["top1"] == 1.0          # confined to {T1} -> T1 is the answer
    assert closed_res["label_space"] == 1


def test_warm_is_called_before_scoring() -> None:
    seen: dict = {}

    class _Spy(MajorityConfig):
        def warm(self, commands):
            seen["n"] = len(commands)
            seen["sample"] = list(commands)

    sessions = [ReplaySession("s", "T1", [
        ReplayObservation("s", 0, "alpha", "T1", row=_row("T1")),
        ReplayObservation("s", 1, "beta", "T1", row=_row("T1")),
    ])]
    run_harness(sessions, _Spy(), [_row("T1")])
    assert seen["n"] == 2
    assert set(seen["sample"]) == {"alpha", "beta"}


def test_latency_with_embedding_is_reported_separately() -> None:
    sessions = build_sessions([_row("T1")])
    res = run_harness(sessions, MajorityConfig(), [_row("T1")])
    assert res["mean_latency_with_embed_ms"] >= res["mean_latency_ms"]
    assert "warm_ms" in res and "embed_ms_per_obs" in res


def test_granular_kg_config_is_a_distinct_arm() -> None:
    assert issubclass(GranularKGConfig, GranularConfig)
    assert GranularKGConfig.name != GranularConfig.name
    assert GranularKGConfig(kg=None).kg_rerank is True
    assert GranularConfig(kg=None).kg_rerank is False


# ---------------------------------------------------------------------------
# Task 4.3 — the SLM arm and the offline subsample
# ---------------------------------------------------------------------------
def test_subsample_is_deterministic_and_sized() -> None:
    sessions = build_sessions([_row(f"T{i:03d}") for i in range(20)])
    a = subsample_sessions(sessions, 5)
    b = subsample_sessions(sessions, 5)
    assert [s.session_id for s in a] == [s.session_id for s in b]
    assert len(a) == 5


def test_subsample_spreads_across_the_ordering() -> None:
    sessions = build_sessions([_row(f"T{i:03d}") for i in range(20)])
    picked = {s.session_id for s in subsample_sessions(sessions, 5)}
    ordered = [s.session_id for s in sessions]
    assert picked != set(ordered[:5])          # not just the first block
    assert max(ordered.index(p) for p in picked) > 10


def test_subsample_larger_than_population_returns_everything() -> None:
    sessions = build_sessions([_row("T1"), _row("T2")])
    assert len(subsample_sessions(sessions, 99)) == 2


def _ambiguous_rows() -> list[dict]:
    """A granule holding TWO techniques, so the candidate pool has more than one entry."""
    a = _row("T1", "discovery")
    b = _row("T2", "discovery")        # identical attributes -> same granule
    c = _row("T3", "execution")
    d = _row("T3", "execution")
    return [a, b, c, d]


def test_slm_arm_ranks_only_supplied_candidates() -> None:
    from gnsr.eval.replay import SLMReasonerConfig
    from gnsr.reasoning.reasoner import TTPProposal

    class _Liar:
        name = "liar"

        def propose(self, command, candidates, context=None):
            return [TTPProposal("T9999", 1.0, source="llm")]   # invents a technique

    cfg = SLMReasonerConfig(_Liar(), kg=None, max_candidates=8)
    cfg.prepare(_ambiguous_rows())
    pred = cfg.predict(ReplayObservation("s", 0, "whoami", "T1", row=_row("T1", "discovery")))
    assert "T9999" not in pred.ranked


def test_slm_arm_keeps_the_full_candidate_pool_of_the_granular_arm() -> None:
    """The arm must expose the same pool as D, or its containment@K is capped by N.

    The model only ever SEES `max_candidates`, but the arm must still carry the granular
    tail, otherwise a large-K comparison against the granular arm would penalise it for a
    reason that has nothing to do with the model.
    """
    from gnsr.eval.replay import SLMReasonerConfig
    from gnsr.reasoning.reasoner import TTPProposal

    class _Flip:
        name = "flip"

        def propose(self, command, candidates, context=None):
            return [TTPProposal(t, 0.5, source="llm") for t in reversed(candidates)]

    rows = _ambiguous_rows()
    obs = ReplayObservation("s", 0, "whoami", "T1", row=_row("T1", "discovery"))

    d = GranularConfig(kg=None)
    d.prepare(rows)
    d_pred = d.predict(obs)

    full = SLMReasonerConfig(_Flip(), kg=None, max_candidates=1)   # model sees ONE
    full.prepare(rows)
    f_pred = full.predict(obs)

    assert len(d_pred.ranked) > 1
    assert set(f_pred.ranked) == set(d_pred.ranked)
    assert len(f_pred.ranked) == len(d_pred.ranked)


def test_slm_arm_with_a_membership_stub_reproduces_the_granular_arm() -> None:
    """The arm must differ from the granular arm ONLY by the re-ranking.

    If this fails, a difference between D and FULL is attributable to something other than
    the model, and the ablation's central contrast is not measuring what it claims.
    """
    from gnsr.eval.replay import SLMReasonerConfig
    from gnsr.reasoning.reasoner import StubReasoner

    rows = _ambiguous_rows()
    sessions = build_sessions([_row("T1", "discovery"), _row("T3", "execution")])
    d = run_harness(sessions, GranularConfig(kg=None), rows)
    full = run_harness(sessions, SLMReasonerConfig(StubReasoner(), kg=None), rows)
    assert full["top1"] == d["top1"]
    assert full["containment_at"] == d["containment_at"]
    assert full["mean_candidate_size"] == d["mean_candidate_size"]


def test_arm_metrics_are_merged_into_the_result() -> None:
    class _WithMetrics(MajorityConfig):
        def metrics(self):
            return {"slm": {"model_calls": 7}}

    sessions = build_sessions([_row("T1")])
    res = run_harness(sessions, _WithMetrics(), [_row("T1")])
    assert res["arm_metrics"] == {"slm": {"model_calls": 7}}


def test_default_arm_metrics_is_empty() -> None:
    sessions = build_sessions([_row("T1")])
    res = run_harness(sessions, MajorityConfig(), [_row("T1")])
    assert res["arm_metrics"] == {}
