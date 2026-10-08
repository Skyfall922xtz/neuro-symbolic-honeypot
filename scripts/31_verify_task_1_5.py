"""Task 1.5 / gate — verify the completed knowledge-graph ingestion.

Checks the material Task 1.1 left on the table is now extracted, and that nothing
from Task 1.1 regressed.

Usage:
    python scripts/31_verify_task_1_5.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR  # noqa: E402
from gnsr.kg.parse_attack import procedure_texts  # noqa: E402

COUNTS = PROCESSED_DIR / "attack_counts.json"
ENTITIES = PROCESSED_DIR / "attack_entities.json"
EDGES = PROCESSED_DIR / "attack_edges.json"

# expected active counts, measured from the pinned v19.2 bundle
EXPECT_GROUP_TECHNIQUE = 4628
EXPECT_CAMPAIGN_TECHNIQUE = 1146
EXPECT_GROUP_SOFTWARE = 1149
EXPECT_CAMPAIGN_SOFTWARE = 172
EXPECT_DETECTS = 697
EXPECT_ANALYTIC = 1758
EXPECT_DATA_COMPONENT = 109
EXPECT_DATA_SOURCE = 38
EXPECT_REVOKED_BY = 157
EXPECT_ATTRIBUTED_TO = 26

# Task 1.1 must not regress
BASELINE = {
    "techniques_active": 697,
    "tactics": 15,
    "mitigations_active": 44,
    "edge_technique_tactic": 872,
    "edge_technique_mitigation": 1448,
    "edge_software_technique": 11362,
    "edge_subtechnique_of": 475,
}


def main() -> int:
    checks: list[tuple[bool, str, str]] = []

    def add(ok: bool, name: str, detail: str = "") -> None:
        checks.append((bool(ok), name, detail))

    counts = json.loads(COUNTS.read_text(encoding="utf-8"))
    entities = json.loads(ENTITIES.read_text(encoding="utf-8"))
    edges = json.loads(EDGES.read_text(encoding="utf-8"))

    # --- Task 1.1 regression -------------------------------------------------
    for key, expected in BASELINE.items():
        add(counts.get(key) == expected, f"baseline unchanged: {key}",
            f"{counts.get(key)} (expected {expected})")

    # --- new entity types ----------------------------------------------------
    add(len(entities.get("detection_strategies", [])) == 699,
        "detection strategies parsed", str(len(entities.get("detection_strategies", []))))
    add(len(entities.get("analytics", [])) == EXPECT_ANALYTIC,
        "analytics parsed", str(len(entities.get("analytics", []))))
    add(len(entities.get("data_components", [])) == EXPECT_DATA_COMPONENT,
        "data components parsed", str(len(entities.get("data_components", []))))
    add(len(entities.get("data_sources", [])) == EXPECT_DATA_SOURCE,
        "data sources parsed", str(len(entities.get("data_sources", []))))

    # --- new edges -----------------------------------------------------------
    for name, expected in (
        ("group_technique", EXPECT_GROUP_TECHNIQUE),
        ("campaign_technique", EXPECT_CAMPAIGN_TECHNIQUE),
        ("group_software", EXPECT_GROUP_SOFTWARE),
        ("campaign_software", EXPECT_CAMPAIGN_SOFTWARE),
        ("detection_strategy_technique", EXPECT_DETECTS),
        ("revoked_by", EXPECT_REVOKED_BY),
        ("attributed_to", EXPECT_ATTRIBUTED_TO),
    ):
        add(len(edges.get(name, [])) == expected, f"edge {name} extracted",
            f"{len(edges.get(name, []))} (expected {expected})")

    add(len(edges.get("detection_strategy_analytic", [])) > 1500,
        "strategy -> analytic links extracted",
        str(len(edges.get("detection_strategy_analytic", []))))
    add(len(edges.get("analytic_data_component", [])) > 4000,
        "analytic -> data component links extracted",
        str(len(edges.get("analytic_data_component", []))))

    # --- edge integrity ------------------------------------------------------
    gt = edges["group_technique"]
    add(all(e["group_id"] and e["technique_id"] for e in gt),
        "every group->technique edge resolves to both ATT&CK ids")
    tech_ids = {t["attack_id"] for t in entities["techniques"]}
    unknown = {e["technique_id"] for e in gt} - tech_ids
    add(not unknown, "group->technique targets are real technique ids", str(sorted(unknown)[:5]))
    group_ids = {g["attack_id"] for g in entities["groups"]}
    unknown_g = {e["group_id"] for e in gt} - group_ids
    add(not unknown_g, "group->technique sources are real group ids", str(sorted(unknown_g)[:5]))

    # --- the overloaded `uses` relationship ----------------------------------
    uc = counts.get("uses_counts", {})
    add(uc.get("group_technique") == EXPECT_GROUP_TECHNIQUE
        and uc.get("campaign_technique") == EXPECT_CAMPAIGN_TECHNIQUE,
        "`uses` is now split across all four source types", str(uc))

    # --- procedure text (the biggest single omission in Task 1.1) ------------
    procs = procedure_texts()
    add(len(procs) > 18000, "procedure descriptions extracted",
        f"{len(procs)} records")
    add(all(p["text"] and p["target_attack_id"] for p in procs),
        "every procedure record has text and a target")
    # `uses` targets are techniques OR software -- count them separately, otherwise
    # the technique figure looks impossibly high (software ids inflate it)
    proc_techs = {p["target_attack_id"] for p in procs if p["target_type"] == "attack-pattern"}
    add(len(proc_techs) > 400, "procedures cover a large share of techniques",
        f"{len(proc_techs)} distinct techniques")
    add(len(proc_techs) <= 858, "distinct technique count cannot exceed the technique space",
        f"{len(proc_techs)} <= 858")
    sample = next((p for p in procs if p["source_type"] == "intrusion-set"), None)
    add(sample is not None, "procedures include actor-level behavioural text")

    passed = sum(1 for ok, _, _ in checks if ok)
    width = max(len(nm) for _, nm, _ in checks)
    for ok, name, detail in checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name:<{width}}  {detail}")
    print(f"\n[verify] {passed}/{len(checks)} checks passed")
    if passed != len(checks):
        print("[verify] GATE FAILED")
        return 1
    print("[verify] GATE PASSED -- Task 1.5 complete")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
