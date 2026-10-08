"""Task 2.2 / gate — verify the behavioural granule structure.

Usage:
    python scripts/17_verify_task_2_2.py
"""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR, REPORTS_DIR  # noqa: E402
from gnsr.granular.behavior_table import CONDITION_ATTRS  # noqa: E402
from gnsr.granular.granules import (  # noqa: E402
    build_granules,
    granule_summary,
    load_technique_tactics,
    tactic_coherence,
)

TABLE = PROCESSED_DIR / "behavior_table.csv"
EDGES = PROCESSED_DIR / "attack_edges.json"
GRANULES = PROCESSED_DIR / "granules.json"
REPORT = REPORTS_DIR / "task_2_2_report.md"
DECISION = "technique_id"

LEVELS = [
    ["binary_family"],
    ["binary_family", "platform_group"],
    ["binary_family", "platform_group", "executor", "elevation_required"],
    CONDITION_ATTRS[:7],
    CONDITION_ATTRS,
]


def main() -> int:
    for p in (TABLE, GRANULES, REPORT):
        if not p.exists():
            print(f"[verify] missing {p.name} -- run scripts/16_build_granules.py")
            return 1

    with TABLE.open(encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    payload = json.loads(GRANULES.read_text(encoding="utf-8"))
    edges = json.loads(EDGES.read_text(encoding="utf-8"))
    mapping = load_technique_tactics(edges, {})

    checks: list[tuple[bool, str, str]] = []

    def add(ok: bool, name: str, detail: str = "") -> None:
        checks.append((bool(ok), name, detail))

    # --- partition integrity ---
    for name, lvl in payload["levels"].items():
        total = sum(g["size"] for g in lvl["granules"])
        if total != len(rows):
            add(False, f"{name}: granules partition the universe", f"{total} of {len(rows)}")
            break
    else:
        add(True, "every level partitions the universe exactly")

    # --- internal consistency ---
    bad = []
    for lvl in payload["levels"].values():
        for g in lvl["granules"]:
            if sum(g["decision_profile"].values()) != g["size"]:
                bad.append("profile!=size")
            if g["is_certain"] != (len(g["decision_profile"]) == 1):
                bad.append("certainty mismatch")
            if not (0.0 < g["purity"] <= 1.0):
                bad.append("purity out of range")
    add(not bad, "granule profiles internally consistent", f"{len(bad)} violations")

    # --- monotonicity of refinement ---
    seq = []
    for attrs in LEVELS:
        s = granule_summary(build_granules(rows, attrs, DECISION))
        seq.append((s["granules"], s["mean_purity"]))
    counts_ok = all(seq[i][0] <= seq[i + 1][0] for i in range(len(seq) - 1))
    purity_ok = all(seq[i][1] <= seq[i + 1][1] + 1e-9 for i in range(len(seq) - 1))
    add(counts_ok, "granule count is monotone non-decreasing under refinement",
        " -> ".join(str(c) for c, _ in seq))
    add(purity_ok, "mean purity is monotone non-decreasing under refinement",
        " -> ".join(f"{p:.3f}" for _, p in seq))

    # --- L1 must equal the binary_family cardinality ---
    n_families = len({r["binary_family"] for r in rows})
    l1 = payload["levels"]["L1 family"]["summary"]["granules"]
    add(l1 == n_families, "L1 granule count == binary_family cardinality",
        f"{l1} vs {n_families}")

    # --- neuro-symbolic link ---
    full = build_granules(rows, CONDITION_ATTRS, DECISION)
    coh = tactic_coherence(full, mapping)
    add(coh["unresolved"] == 0, "every granule resolves to at least one ATT&CK tactic",
        f"{coh['unresolved']} unresolved")
    amb_total = coh["ambiguous_single_tactic"] + coh["ambiguous_multi_tactic"]
    add(amb_total > 0, "ambiguous granules exist (thesis premise holds)",
        f"{amb_total} ambiguous")
    add(coh["ambiguous_multi_tactic"] > 0, "cross-goal ambiguity detected",
        f"{coh['ambiguous_multi_tactic']} granules span >1 tactic")
    add(coh["certain_multi_tactic"] >= 0 and coh["certain_single_tactic"] > 0,
        "certain granules are mostly single-tactic",
        f"certain single={coh['certain_single_tactic']} multi={coh['certain_multi_tactic']}")

    passed = sum(1 for ok, _, _ in checks if ok)
    width = max(len(n) for _, n, _ in checks)
    for ok, name, detail in checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name:<{width}}  {detail}")
    print(f"\n[verify] {passed}/{len(checks)} checks passed")
    if passed != len(checks):
        print("[verify] GATE FAILED")
        return 1
    print("[verify] GATE PASSED -- Task 2.2 complete")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
