"""Task 1.2 / gate — verify the Neo4j graph matches the parsed artifacts.

Checks node/relationship counts against data/processed/attack_counts.json and
re-asserts the golden relationships against the live graph. Exits 0 iff all pass.

Usage:
    python scripts/06_verify_task_1_2.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR  # noqa: E402
from gnsr.kg.build_graph import get_driver, graph_stats  # noqa: E402

# node label -> expected count key in attack_counts.json (graph is ACTIVE-only)
_NODE_EXPECT = {
    "Technique": "techniques_active",
    "Tactic": "tactics_active",
    "Mitigation": "mitigations_active",
    "Software": "software_active",
    "Group": "groups_active",
    "Campaign": "campaigns_active",
}
# relationship type -> expected count key
_REL_EXPECT = {
    "IN_TACTIC": "edge_technique_tactic",
    "MITIGATES": "edge_technique_mitigation",
    "USES": "edge_software_technique",
    "SUBTECHNIQUE_OF": "edge_subtechnique_of",
}


def main() -> int:
    counts = json.loads((PROCESSED_DIR / "attack_counts.json").read_text(encoding="utf-8"))
    driver = get_driver()
    checks: list[tuple[bool, str, str]] = []
    try:
        driver.verify_connectivity()
        stats = graph_stats(driver)

        for label, key in _NODE_EXPECT.items():
            got, want = stats["nodes"][label], counts[key]
            checks.append((got == want, f"node (:{label}) == {want}", f"got {got}"))
        for rel, key in _REL_EXPECT.items():
            got, want = stats["relationships"][rel], counts[key]
            checks.append((got == want, f"rel [:{rel}] == {want}", f"got {got}"))

        # golden relationships against the live graph
        golden = [
            ("golden: (T1047)-[:IN_TACTIC]->(execution)",
             "MATCH (t:Technique {attack_id:'T1047'})-[:IN_TACTIC]->(k:Tactic {shortname:'execution'}) RETURN count(*) AS c"),
            ("golden: (M1031)-[:MITIGATES]->(T1568)",
             "MATCH (m:Mitigation {attack_id:'M1031'})-[:MITIGATES]->(t:Technique {attack_id:'T1568'}) RETURN count(*) AS c"),
            ("golden: (S0061)-[:USES]->(T1046)",
             "MATCH (s:Software {attack_id:'S0061'})-[:USES]->(t:Technique {attack_id:'T1046'}) RETURN count(*) AS c"),
            ("golden: (T1055.011)-[:SUBTECHNIQUE_OF]->(T1055)",
             "MATCH (a:Technique {attack_id:'T1055.011'})-[:SUBTECHNIQUE_OF]->(b:Technique {attack_id:'T1055'}) RETURN count(*) AS c"),
        ]
        with driver.session() as s:
            for name, cypher in golden:
                c = s.run(cypher).single()["c"]
                checks.append((c >= 1, name, f"matches {c}"))
    finally:
        driver.close()

    passed = sum(1 for ok, _, _ in checks if ok)
    width = max(len(n) for _, n, _ in checks)
    for ok, name, detail in checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name:<{width}}  {detail}")
    print(f"\n[verify] {passed}/{len(checks)} checks passed")
    if passed != len(checks):
        print("[verify] GATE FAILED -- do not proceed to Task 1.3")
        return 1
    print("[verify] GATE PASSED -- Task 1.2 complete")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
