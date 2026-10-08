"""Tests for Task 1.2 — Neo4j graph + Cypher queries.

These need the Neo4j container running; they skip cleanly if it is not reachable
so the suite still passes in a fresh checkout.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR  # noqa: E402
from gnsr.kg.build_graph import get_driver, graph_stats  # noqa: E402
from gnsr.kg.queries import QUERIES, run_named  # noqa: E402


@pytest.fixture(scope="module")
def driver():
    d = get_driver()
    try:
        d.verify_connectivity()
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"Neo4j not reachable: {exc}")
    yield d
    d.close()


@pytest.fixture(scope="module")
def counts() -> dict:
    return json.loads((PROCESSED_DIR / "attack_counts.json").read_text(encoding="utf-8"))


def test_graph_counts_match_artifacts(driver, counts) -> None:
    stats = graph_stats(driver)
    assert stats["nodes"]["Technique"] == counts["techniques_active"]
    assert stats["nodes"]["Mitigation"] == counts["mitigations_active"]
    assert stats["relationships"]["USES"] == counts["edge_software_technique"]
    assert stats["relationships"]["SUBTECHNIQUE_OF"] == counts["edge_subtechnique_of"]


def test_privilege_escalation_query_returns_techniques(driver) -> None:
    rows = run_named(driver, "techniques_in_tactic", tactic="privilege-escalation")
    ids = {r["technique"] for r in rows}
    assert {"T1055", "T1068", "T1548"} <= ids


def test_credential_dumping_has_mitigations(driver) -> None:
    rows = run_named(driver, "mitigations_for_technique", technique="T1003")
    assert len(rows) >= 5
    assert any(r["mitigation"] == "M1015" for r in rows)


def test_every_named_query_executes(driver) -> None:
    for name in QUERIES:
        run_named(driver, name)  # must not raise
