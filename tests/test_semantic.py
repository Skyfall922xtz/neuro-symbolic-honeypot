"""Tests for the optional semantic arm and its fusion helpers.

The semantic arm is optional by design: the honeypot must answer a command even when no
embedding server is running. These tests cover the pure rescaling and every degradation
path without requiring Ollama.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.honeypot.semantic import (  # noqa: E402
    SEMANTIC_CEILING,
    SEMANTIC_FLOOR,
    SemanticArm,
    normalized,
)


def test_normalized_maps_the_measured_cosine_band() -> None:
    mid = (SEMANTIC_FLOOR + SEMANTIC_CEILING) / 2
    out = normalized({"T1": SEMANTIC_FLOOR, "T2": mid, "T3": SEMANTIC_CEILING})
    assert out["T1"] == 0.0
    assert out["T3"] == 1.0
    assert out["T2"] == pytest.approx(0.5)


def test_normalized_clamps_outside_the_band() -> None:
    assert normalized({"T1": 0.1}) == {"T1": 0.0}
    assert normalized({"T1": 0.99}) == {"T1": 1.0}


def test_normalized_preserves_ordering_without_pinning_the_top() -> None:
    """Regression: min-max rescaling forced the top candidate to exactly 1.0 on every
    query, which saturated the fused membership at 0.5 and destroyed the confidence
    signal in live sessions (many turns reported confidence=0.500)."""
    out = normalized({"T1": 0.579, "T2": 0.514, "T3": 0.437})
    assert out["T1"] < 1.0
    assert out["T1"] > out["T2"] > out["T3"]
    assert out["T3"] > 0.0


def test_normalized_empty_is_empty() -> None:
    assert normalized({}) == {}


def test_missing_index_degrades_to_unavailable(tmp_path: Path) -> None:
    arm = SemanticArm.load(tmp_path)
    assert arm.available is False
    assert arm.healthy is False
    assert arm.scores("whoami") == {}


def test_query_failure_disables_the_arm_without_raising() -> None:
    """A model server must never break the command path."""
    arm = SemanticArm(records=[{"technique_id": "T1"}], matrix=object(), model="no-such-model")
    assert arm.available is True
    assert arm.scores("whoami") == {}
    assert arm.healthy is False


def test_scores_are_memoised() -> None:
    arm = SemanticArm(records=[{"technique_id": "T1"}], matrix=object(), model="no-such-model")
    arm._cache["whoami"] = {"T1": 0.5}
    assert arm.scores("whoami") == {"T1": 0.5}
