"""Task 4.10 — tests for the temporal intent estimator.

Pure logic, no model server and no dataset: the estimator is handed tactic or
technique mass and returns a posterior, so every property here is checkable by
hand.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.honeypot.temporal import (  # noqa: E402
    IntentEstimate,
    TemporalIntent,
    summarise_history,
    tactic_mass_from_memberships,
    top_tactics,
)


# --------------------------------------------------------------------------
# construction guards
# --------------------------------------------------------------------------
@pytest.mark.parametrize("kwargs", [
    {"step_decay": 0.0}, {"step_decay": 1.5},
    {"time_decay": 0.0}, {"time_decay": 2.0},
    {"time_constant": 0.0}, {"time_constant": -1.0},
    {"window": 0},
])
def test_invalid_parameters_are_rejected(kwargs) -> None:
    with pytest.raises(ValueError):
        TemporalIntent(**kwargs)


def test_decay_of_one_is_allowed_and_means_no_decay() -> None:
    ti = TemporalIntent(step_decay=1.0)
    for _ in range(5):
        ti.observe({"a": 1.0})
    assert ti.weights() == [1.0] * 5


# --------------------------------------------------------------------------
# step decay
# --------------------------------------------------------------------------
def test_step_weights_follow_the_decay_factor() -> None:
    """Weights are relative to the NEWEST observation, which carries 1.0."""
    ti = TemporalIntent(step_decay=0.5)
    for _ in range(4):
        ti.observe({"a": 1.0})
    assert ti.weights() == pytest.approx([0.125, 0.25, 0.5, 1.0])


def test_an_empty_mass_still_advances_the_clock() -> None:
    """A command the classifier could not place is still evidence of *something*.

    It contributes no mass, but it must still age the earlier observations,
    otherwise a long run of unclassifiable commands would freeze the belief.
    """
    ti = TemporalIntent(step_decay=0.5)
    ti.observe({"a": 1.0})
    ti.observe({})
    ti.observe({"a": 1.0})
    assert ti.weights() == pytest.approx([0.25, 0.5, 1.0])
    assert ti.estimate().observed == 3


def test_posterior_is_normalised() -> None:
    ti = TemporalIntent()
    ti.observe({"a": 3.0, "b": 1.0})
    assert sum(ti.posterior().values()) == pytest.approx(1.0)
    assert ti.posterior()["a"] == pytest.approx(0.75)


def test_negative_and_zero_mass_is_dropped() -> None:
    ti = TemporalIntent()
    ti.observe({"a": 1.0, "b": -5.0, "c": 0.0})
    post = ti.posterior()
    assert "b" not in post and "c" not in post
    assert post["a"] == pytest.approx(1.0)


# --------------------------------------------------------------------------
# time decay
# --------------------------------------------------------------------------
def test_a_long_gap_weakens_the_previous_context() -> None:
    """The point of time decay: a pause should discount what came before it."""
    tight = TemporalIntent(step_decay=1.0, time_decay=0.5, time_constant=60.0)
    loose = TemporalIntent(step_decay=1.0, time_decay=0.5, time_constant=60.0)
    tight.observe({"a": 1.0}, at=0.0)
    tight.observe({"b": 1.0}, at=1.0)          # 1 second later
    loose.observe({"a": 1.0}, at=0.0)
    loose.observe({"b": 1.0}, at=600.0)        # ten minutes later
    assert tight.posterior()["a"] > loose.posterior()["a"]
    assert loose.posterior()["b"] > tight.posterior()["b"]


def test_first_observation_has_no_gap_to_measure() -> None:
    ti = TemporalIntent(step_decay=1.0)
    ti.observe({"a": 1.0}, at=12345.0)
    assert ti.weights() == [1.0]


def test_time_decay_is_skipped_when_no_timestamp_is_given() -> None:
    ti = TemporalIntent(step_decay=1.0)
    ti.observe({"a": 1.0})
    ti.observe({"a": 1.0})
    assert ti.weights() == [1.0, 1.0]


def test_time_decay_is_exponential_in_the_gap() -> None:
    ti = TemporalIntent(step_decay=1.0, time_decay=0.5, time_constant=10.0)
    ti.observe({"a": 1.0}, at=0.0)
    ti.observe({"a": 1.0}, at=10.0)   # one time constant before the end
    ti.observe({"a": 1.0}, at=20.0)   # the newest, so it anchors at 1.0
    assert ti.weights() == pytest.approx([0.25, 0.5, 1.0])


# --------------------------------------------------------------------------
# phase tracking
# --------------------------------------------------------------------------
def test_phase_holds_while_the_signal_is_stable() -> None:
    ti = TemporalIntent(step_decay=0.5, window=3)
    for _ in range(4):
        ti.observe({"a": 1.0})
    assert ti.phase() == "a"
    assert ti.estimate().transitions == 0
    assert ti.estimate().phase_age == 4


def test_phase_flips_once_the_window_agrees() -> None:
    """A single dissenting command must NOT flip the phase; a sustained run must."""
    ti = TemporalIntent(step_decay=0.5, window=3)
    for _ in range(4):
        ti.observe({"a": 1.0})
    ti.observe({"b": 1.0})
    assert ti.phase() == "a", "one dissent in a window of 3 is not a phase change"
    assert ti.estimate().transitions == 0

    ti.observe({"b": 1.0})
    assert ti.phase() == "b", "two of the last three is a phase change"
    assert ti.estimate().transitions == 1
    assert ti.estimate().phase_age == 1, "age restarts on a transition"

    ti.observe({"b": 1.0})
    assert ti.estimate().phase_age == 2, "and then counts up"


def test_transitions_count_each_change() -> None:
    ti = TemporalIntent(step_decay=0.5, window=2)
    for label in ("a", "b", "a"):
        for _ in range(3):
            ti.observe({label: 1.0})
    assert ti.estimate().transitions == 2


def test_history_records_the_per_observation_leader() -> None:
    ti = TemporalIntent()
    ti.observe({"a": 1.0})
    ti.observe({"b": 1.0})
    ti.observe({})
    assert ti.tactic_history() == ["a", "b", None]


# --------------------------------------------------------------------------
# support / estimate shape
# --------------------------------------------------------------------------
def test_support_counts_only_observations_above_the_floor() -> None:
    ti = TemporalIntent(step_decay=0.5, support_floor=0.2)
    for _ in range(5):
        ti.observe({"a": 1.0})
    est = ti.estimate()
    assert est.observed == 5
    assert est.support == 3, "weights 1.0, 0.5, 0.25 pass; 0.125 and 0.0625 do not"


def test_estimate_reports_a_margin_between_the_top_two() -> None:
    ti = TemporalIntent()
    ti.observe({"a": 3.0, "b": 1.0})
    est = ti.estimate()
    assert est.tactic == "a"
    assert est.runner_up == "b"
    assert est.confidence == pytest.approx(0.75)
    assert est.margin == pytest.approx(0.5)


def test_estimate_of_nothing_is_empty_but_valid() -> None:
    est = TemporalIntent().estimate()
    assert est.tactic is None
    assert est.confidence == 0.0
    assert est.support == 0
    assert est.posterior == ()


def test_estimate_round_trips_through_as_dict() -> None:
    ti = TemporalIntent()
    ti.observe({"a": 1.0})
    est = ti.estimate()
    payload = est.as_dict()
    assert payload["tactic"] == "a"
    assert payload["history"] == ["a"]
    assert payload["posterior"] == [["a", 1.0]]
    # The frozen dataclass rebuilds from its own fields unchanged.
    rebuilt = IntentEstimate(**{f: getattr(est, f) for f in est.__dataclass_fields__})
    assert rebuilt == est


def test_reset_clears_everything() -> None:
    ti = TemporalIntent()
    for _ in range(3):
        ti.observe({"a": 1.0})
    ti.reset()
    est = ti.estimate()
    assert est.observed == 0 and est.tactic is None
    assert ti.phase() is None
    assert ti.weights() == []


# --------------------------------------------------------------------------
# tactic projection helper
# --------------------------------------------------------------------------
def test_multi_tactic_technique_contributes_to_each() -> None:
    """T1059 is execution AND often persistence; the mass is a mass, not a partition."""
    mass = tactic_mass_from_memberships(
        {"T1059": 1.0}, lambda t: {"execution", "persistence"})
    assert mass == {"execution": 1.0, "persistence": 1.0}


def test_projection_ignores_non_positive_membership() -> None:
    assert tactic_mass_from_memberships({"T1": 0.0, "T2": -1.0}, lambda t: {"x"}) == {}


def test_projection_of_a_technique_with_no_tactics_is_empty() -> None:
    assert tactic_mass_from_memberships({"T1": 1.0}, lambda t: ()) == {}


def test_top_tactics_orders_and_limits() -> None:
    assert top_tactics({"a": 0.1, "b": 0.5, "c": 0.3}, limit=2) == [("b", 0.5), ("c", 0.3)]


def test_top_tactics_breaks_ties_deterministically() -> None:
    assert top_tactics({"b": 0.5, "a": 0.5}, limit=2) == [("a", 0.5), ("b", 0.5)]


def test_history_summary_run_length_encodes() -> None:
    assert summarise_history(["a", "a", "b", None, None]) == [
        ("a", 2), ("b", 1), (None, 2)]
    assert summarise_history([]) == []
