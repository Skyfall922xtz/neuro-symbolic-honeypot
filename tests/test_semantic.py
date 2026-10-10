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

from gnsr.honeypot.semantic import SemanticArm, normalized  # noqa: E402


def test_normalized_rescales_to_unit_range() -> None:
    out = normalized({"T1": 0.4, "T2": 0.6, "T3": 0.8})
    assert out["T1"] == 0.0
    assert out["T3"] == 1.0
    assert out["T2"] == pytest.approx(0.5)


def test_normalized_flat_retrieval_carries_no_ordering() -> None:
    """A single or flat result must not be inflated into a false certainty."""
    assert normalized({"T1": 0.7}) == {"T1": 1.0}
    assert normalized({"T1": 0.5, "T2": 0.5}) == {"T1": 1.0, "T2": 1.0}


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
