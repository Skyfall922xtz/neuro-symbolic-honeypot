"""Tests for Task 1.1 — ATT&CK STIX 2.1 parsing.

These parse the pinned raw bundle directly (skipped if it is absent, so the suite
still runs in a fresh checkout). Run with:
    python -m pytest tests/ -v
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common import config  # noqa: E402
from gnsr.common.paths import RAW_DIR  # noqa: E402
from gnsr.kg.parse_attack import parse_bundle  # noqa: E402
from gnsr.kg.verify import EXPECTED, run_checks  # noqa: E402

RAW = RAW_DIR / config.ATTACK_BUNDLE_FILENAME


@pytest.fixture(scope="module")
def parsed() -> dict:
    if not RAW.exists():
        pytest.skip(f"raw bundle not present ({RAW.name}); run scripts/01_fetch_attack.py")
    return parse_bundle(json.loads(RAW.read_text(encoding="utf-8")))


def test_all_verification_checks_pass(parsed: dict) -> None:
    failed = [c for c in run_checks(parsed) if not c["ok"]]
    assert not failed, "failed checks: " + "; ".join(f"{c['name']} ({c['detail']})" for c in failed)


@pytest.mark.parametrize("key,want", list(EXPECTED.items()))
def test_expected_count(parsed: dict, key: str, want: object) -> None:
    assert parsed["counts"][key] == want


def test_t1047_is_execution_tactic(parsed: dict) -> None:
    assert any(
        e["technique_id"] == "T1047" and e["tactic_shortname"] == "execution"
        for e in parsed["edges"]["technique_tactic"]
    )


def test_t1055_011_is_subtechnique_of_t1055(parsed: dict) -> None:
    assert any(
        e["subtechnique_id"] == "T1055.011" and e["technique_id"] == "T1055"
        for e in parsed["edges"]["subtechnique_of"]
    )


def test_m1031_mitigates_t1568(parsed: dict) -> None:
    assert any(
        e["mitigation_id"] == "M1031" and e["technique_id"] == "T1568"
        for e in parsed["edges"]["technique_mitigation"]
    )


def test_s0061_uses_t1046(parsed: dict) -> None:
    assert any(
        e["software_id"] == "S0061" and e["technique_id"] == "T1046"
        for e in parsed["edges"]["software_technique"]
    )


def test_ta0112_is_defense_impairment(parsed: dict) -> None:
    """v19 added the 'defense-impairment' tactic (TA0112)."""
    assert any(
        t["attack_id"] == "TA0112" and t["shortname"] == "defense-impairment"
        for t in parsed["entities"]["tactics"]
    )


def test_deprecated_techniques_are_excluded_from_active(parsed: dict) -> None:
    """The 858 -> 697 gap proves the revoked/deprecated filter is doing work."""
    c = parsed["counts"]
    assert c["attack_pattern_total"] == 858
    assert c["techniques_active"] == 697
    assert c["attack_pattern_total"] > c["techniques_active"]
