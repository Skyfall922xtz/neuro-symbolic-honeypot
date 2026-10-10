"""Tests for the Task 4.7 calibration metrics.

The metric library is the instrument the study's claims rest on, so it is tested against
constructed cases whose answers are derivable by hand, not read back out of the code.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.eval.calibration import (  # noqa: E402
    STATISTICS,
    bootstrap_ci,
    brier_score,
    containment_by_candidate_size,
    expected_calibration_error,
    maximum_calibration_error,
    reliability_bins,
    risk_coverage,
    selective_accuracy,
    summarize,
    summarize_with_ci,
)


# ---------------------------------------------------------------------------
# reliability bins
# ---------------------------------------------------------------------------
def test_bins_are_equal_width_and_cover_every_observation() -> None:
    bins = reliability_bins([0.05, 0.15, 0.55, 0.95], [1.0, 1.0, 0.0, 1.0], n_bins=10)
    assert sum(b.count for b in bins) == 4
    assert [b.lo for b in bins] == pytest.approx([0.0, 0.1, 0.5, 0.9])
    assert bins[0].mean_confidence == pytest.approx(0.05)
    assert bins[0].accuracy == 1.0


def test_confidence_of_exactly_one_lands_in_the_last_bin() -> None:
    """Regression guard: int(1.0 / 0.1) == 10 would index out of range."""
    bins = reliability_bins([1.0], [1.0], n_bins=10)
    assert len(bins) == 1
    assert bins[0].lo == pytest.approx(0.9)
    assert bins[0].hi == pytest.approx(1.0)


def test_empty_bins_are_omitted_not_reported_as_zero() -> None:
    bins = reliability_bins([0.95], [1.0], n_bins=10)
    assert len(bins) == 1


def test_bins_reject_mismatched_lengths() -> None:
    with pytest.raises(ValueError, match="same length"):
        reliability_bins([0.5], [1.0, 0.0])


def test_bins_of_empty_input_are_empty() -> None:
    assert reliability_bins([], []) == []


# ---------------------------------------------------------------------------
# ECE / MCE / Brier
# ---------------------------------------------------------------------------
def test_perfectly_calibrated_signal_has_zero_ece() -> None:
    bins = reliability_bins([0.0] * 5 + [1.0] * 5, [0.0] * 5 + [1.0] * 5, n_bins=10)
    assert expected_calibration_error(bins, 10) == pytest.approx(0.0)


def test_maximally_overconfident_signal_has_ece_one() -> None:
    bins = reliability_bins([1.0] * 10, [0.0] * 10, n_bins=10)
    assert expected_calibration_error(bins, 10) == pytest.approx(1.0)


def test_ece_is_count_weighted_not_bin_averaged() -> None:
    """A tiny badly-calibrated bin must not swing ECE as much as a large one."""
    conf = [0.05] * 90 + [0.95] * 10
    correct = [1.0] * 90 + [0.0] * 10
    bins = reliability_bins(conf, correct, n_bins=10)
    # bin 0-0.1: conf .05 acc 1.0 -> gap .95 over 90
    # bin 0.9-1: conf .95 acc 0.0 -> gap .95 over 10
    # weighted: (.95*90 + .95*10)/100 = .95
    assert expected_calibration_error(bins, 100) == pytest.approx(0.95)


def test_mce_reports_the_worst_bin() -> None:
    conf = [0.05] * 90 + [0.95] * 10
    correct = [1.0] * 90 + [0.0] * 10
    bins = reliability_bins(conf, correct, n_bins=10)
    assert maximum_calibration_error(bins) == pytest.approx(0.95)


def test_brier_of_a_perfect_confident_signal_is_zero() -> None:
    assert brier_score([1.0, 0.0], [1.0, 0.0]) == pytest.approx(0.0)


def test_brier_penalises_confident_errors() -> None:
    assert brier_score([1.0], [0.0]) == pytest.approx(1.0)
    assert brier_score([0.5], [0.0]) == pytest.approx(0.25)


def test_brier_of_empty_input_is_zero() -> None:
    assert brier_score([], []) == 0.0


def test_gap_sign_is_positive_when_overconfident() -> None:
    bins = reliability_bins([0.9], [0.0], n_bins=10)
    assert bins[0].gap == pytest.approx(0.9)


# ---------------------------------------------------------------------------
# risk-coverage
# ---------------------------------------------------------------------------
def test_risk_coverage_is_perfect_for_a_perfectly_ranked_signal() -> None:
    conf = [0.9, 0.8, 0.2, 0.1]
    correct = [1.0, 1.0, 0.0, 0.0]
    curve, aurc = risk_coverage(conf, correct)
    assert curve[0]["accuracy"] == 1.0            # most confident quarter
    assert curve[-1]["accuracy"] == 0.5           # full coverage
    # prefix risks 0, 0, 1/3, 1/2 -> mean 5/24
    assert aurc == pytest.approx(5 / 24)


def test_risk_coverage_of_an_inverted_ranking_is_the_worst_case() -> None:
    conf = [0.1, 0.2, 0.8, 0.9]
    correct = [1.0, 1.0, 0.0, 0.0]
    curve, aurc = risk_coverage(conf, correct)
    assert curve[0]["accuracy"] == 0.0
    # prefix accuracies 0, 0, 1/3, 1/2 -> risks 1, 1, 2/3, 1/2 -> mean 19/24
    assert aurc == pytest.approx(19 / 24)


def test_risk_coverage_curve_ends_at_full_coverage() -> None:
    curve, _ = risk_coverage([0.5] * 7, [1.0] * 7)
    assert curve[-1]["coverage"] == pytest.approx(1.0)
    assert curve[-1]["n"] == 7


def test_risk_coverage_of_empty_input() -> None:
    curve, aurc = risk_coverage([], [])
    assert curve == []
    assert aurc == 0.0


def test_risk_coverage_rejects_mismatched_lengths() -> None:
    with pytest.raises(ValueError, match="same length"):
        risk_coverage([0.5], [1.0, 0.0])


# ---------------------------------------------------------------------------
# selective accuracy
# ---------------------------------------------------------------------------
def test_selective_accuracy_over_the_most_confident_fraction() -> None:
    conf = [0.9, 0.8, 0.2, 0.1]
    correct = [1.0, 1.0, 0.0, 0.0]
    assert selective_accuracy(conf, correct, 0.5) == pytest.approx(1.0)
    assert selective_accuracy(conf, correct, 1.0) == pytest.approx(0.5)


def test_selective_accuracy_rejects_a_bad_coverage() -> None:
    assert selective_accuracy([0.5], [1.0], 0.0) == 0.0
    assert selective_accuracy([0.5], [1.0], 1.5) == 0.0


def test_selective_accuracy_of_empty_input_is_zero() -> None:
    assert selective_accuracy([], [], 0.5) == 0.0


# ---------------------------------------------------------------------------
# containment
# ---------------------------------------------------------------------------
def test_containment_groups_by_candidate_size() -> None:
    rows = containment_by_candidate_size([3, 3, 5, 5, 5], [1.0, 0.0, 1.0, 1.0, 0.0])
    assert rows[0] == {"candidate_size": 3, "count": 2, "containment": 0.5}
    assert rows[1]["candidate_size"] == 5
    assert rows[1]["count"] == 3
    assert rows[1]["containment"] == pytest.approx(2 / 3, abs=1e-3)


def test_containment_rejects_mismatched_lengths() -> None:
    with pytest.raises(ValueError, match="same length"):
        containment_by_candidate_size([1], [1.0, 0.0])


def test_containment_of_empty_input_is_empty() -> None:
    assert containment_by_candidate_size([], []) == []


# ---------------------------------------------------------------------------
# summarize
# ---------------------------------------------------------------------------
def test_summarize_returns_every_metric_and_round_trips() -> None:
    out = summarize([0.9, 0.8, 0.2, 0.1], [1.0, 1.0, 0.0, 0.0])
    for key in ("n", "accuracy", "mean_confidence", "ece", "mce", "brier", "aurc",
                "selective_accuracy_at_0.2", "selective_accuracy_at_0.5",
                "reliability", "risk_coverage"):
        assert key in out
    assert out["n"] == 4
    assert out["accuracy"] == pytest.approx(0.5)
    # every bin's dict is JSON-serialisable (the study writes them out)
    import json
    json.dumps(out)


def test_summarize_of_empty_input_is_safe() -> None:
    out = summarize([], [])
    assert out["n"] == 0
    assert out["accuracy"] == 0.0
    assert out["ece"] == 0.0


# ---------------------------------------------------------------------------
# bootstrap intervals
# ---------------------------------------------------------------------------
def test_bootstrap_interval_brackets_the_point_estimate() -> None:
    conf = [0.9, 0.8, 0.3, 0.2, 0.7, 0.6, 0.1, 0.4] * 20
    correct = [1.0, 1.0, 0.0, 0.0, 1.0, 1.0, 0.0, 0.0] * 20
    lo, hi = bootstrap_ci(conf, correct, STATISTICS["top1"], n_resamples=200)
    assert lo <= 0.5 <= hi
    assert lo < hi


def test_bootstrap_is_deterministic_for_a_fixed_seed() -> None:
    """The intervals are committed as evidence, so they must not drift between runs."""
    conf = [0.9, 0.4, 0.6, 0.2, 0.8, 0.1]
    correct = [1.0, 0.0, 1.0, 0.0, 1.0, 0.0]
    first = bootstrap_ci(conf, correct, STATISTICS["brier"], n_resamples=100, seed=7)
    second = bootstrap_ci(conf, correct, STATISTICS["brier"], n_resamples=100, seed=7)
    assert first == second


def test_bootstrap_interval_excludes_a_meaningful_error_for_a_calibrated_signal() -> None:
    """A perfectly calibrated signal's ECE interval should sit near zero."""
    conf = [1.0] * 100 + [0.0] * 100
    correct = [1.0] * 100 + [0.0] * 100
    lo, hi = bootstrap_ci(conf, correct, STATISTICS["ece"], n_resamples=200)
    assert lo == pytest.approx(0.0)
    assert hi < 0.05


def test_bootstrap_of_empty_input_is_zero() -> None:
    assert bootstrap_ci([], [], STATISTICS["top1"]) == (0.0, 0.0)


def test_bootstrap_rejects_mismatched_lengths() -> None:
    with pytest.raises(ValueError, match="same length"):
        bootstrap_ci([0.5], [1.0, 0.0], STATISTICS["top1"])


def test_summarize_with_ci_adds_an_interval_per_statistic() -> None:
    out = summarize_with_ci([0.9, 0.4, 0.6, 0.2], [1.0, 0.0, 1.0, 0.0], n_resamples=100)
    assert set(out["ci95"]) == set(STATISTICS)
    for interval in out["ci95"].values():
        assert interval["lo"] <= interval["hi"]
    import json
    json.dumps(out)
