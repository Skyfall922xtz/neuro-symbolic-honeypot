"""Task 1.6 — tests for the multi-record (procedure) index helpers.

No network: `embed_texts` is not exercised here, only the record construction and
ranking logic that decides what gets embedded and how a technique is scored.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.kg.semantic_search import (  # noqa: E402
    PROCEDURE_CHAR_LIMIT,
    PROCEDURE_MAX_PER_TECHNIQUE,
    procedure_index_records,
    rank_from_scores,
    technique_index_records,
)


def _proc(tech: str, source: str, text: str = "did a thing", target_type: str = "attack-pattern"):
    return {
        "target_attack_id": tech,
        "target_type": target_type,
        "source_attack_id": source,
        "source_type": "intrusion-set",
        "text": text,
    }


# ---------------------------------------------------------------------------
# record construction
# ---------------------------------------------------------------------------
def test_software_targets_are_excluded() -> None:
    """A `uses` edge can point at software; only techniques belong in the index."""
    rows = [_proc("T1003", "G0001"), _proc("S0002", "G0001", target_type="malware")]
    entries = procedure_index_records(rows)
    assert {e["technique_id"] for e in entries} == {"T1003"}


def test_missing_target_id_is_excluded() -> None:
    rows = [{"target_attack_id": None, "target_type": "attack-pattern",
             "source_attack_id": "G1", "text": "x"}]
    assert procedure_index_records(rows) == []


def test_cap_is_enforced_per_technique() -> None:
    rows = [_proc("T1003", f"G{i:03d}") for i in range(30)]
    entries = procedure_index_records(rows)
    assert len(entries) == PROCEDURE_MAX_PER_TECHNIQUE


def test_cap_selection_is_deterministic_and_ordered() -> None:
    rows = [_proc("T1003", f"G{i:03d}") for i in range(10)]
    a = procedure_index_records(rows)
    b = procedure_index_records(rows)
    assert a == b
    assert [e["source"] for e in a] == sorted(e["source"] for e in a)


def test_text_is_truncated() -> None:
    rows = [_proc("T1003", "G1", text="x" * 5000)]
    entry = procedure_index_records(rows)[0]
    assert len(entry["text"]) == PROCEDURE_CHAR_LIMIT


def test_empty_text_is_dropped() -> None:
    rows = [_proc("T1003", "G1", text="   ")]
    assert procedure_index_records(rows) == []


def test_multiple_techniques_are_kept_separate() -> None:
    rows = [_proc("T1003", "G1"), _proc("T1059", "G2"), _proc("T1003", "G3")]
    entries = procedure_index_records(rows)
    assert len(entries) == 3
    assert {e["technique_id"] for e in entries} == {"T1003", "T1059"}


def test_kind_is_labelled() -> None:
    assert procedure_index_records([_proc("T1003", "G1")])[0]["kind"] == "procedure"


# ---------------------------------------------------------------------------
# definition records share the shape
# ---------------------------------------------------------------------------
def test_technique_records_share_the_shape() -> None:
    defs = technique_index_records(
        [{"attack_id": "T1003", "name": "OS Credential Dumping", "text": "OS Credential Dumping. ..."}]
    )
    assert defs[0]["kind"] == "definition"
    assert defs[0]["technique_id"] == "T1003"
    assert defs[0]["text"]


# ---------------------------------------------------------------------------
# ranking
# ---------------------------------------------------------------------------
def test_rank_from_scores_sorts_desc_then_name() -> None:
    ranked = rank_from_scores({"T2": 0.5, "T1": 0.5, "T3": 0.9})
    assert [t for t, _ in ranked] == ["T3", "T1", "T2"]


def test_rank_from_scores_empty() -> None:
    assert rank_from_scores({}) == []
