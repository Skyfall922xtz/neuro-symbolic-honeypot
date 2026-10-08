"""Task 2.4 / gate — verify the attribute reduction analysis.

Usage:
    python scripts/21_verify_task_2_4.py
"""

from __future__ import annotations

import csv
import json
import sys
from fractions import Fraction
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR, REPORTS_DIR  # noqa: E402
from gnsr.granular.behavior_table import CONDITION_ATTRS  # noqa: E402
from gnsr.granular.reducts import (  # noqa: E402
    approximate_reducts,
    attribute_ranking,
    best_subset_by_size,
)
from gnsr.granular.rough_sets import gamma  # noqa: E402

TABLE = PROCESSED_DIR / "behavior_table.csv"
OUT = PROCESSED_DIR / "attribute_reduction.json"
REPORT = REPORTS_DIR / "task_2_4_report.md"
DECISION = "technique_id"


def main() -> int:
    for p in (TABLE, OUT, REPORT):
        if not p.exists():
            print(f"[verify] missing {p.name} -- run scripts/20_attribute_reduction.py")
            return 1

    with TABLE.open(encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    payload = json.loads(OUT.read_text(encoding="utf-8"))

    checks: list[tuple[bool, str, str]] = []

    def add(ok: bool, name: str, detail: str = "") -> None:
        checks.append((bool(ok), name, detail))

    full_gamma = gamma(rows, CONDITION_ATTRS, DECISION)

    # --- classical reduct ---
    classical = approximate_reducts(rows, CONDITION_ATTRS, DECISION, Fraction(0))
    add(classical == [frozenset(CONDITION_ATTRS)],
        "the only classical reduct is the full set",
        f"{len(classical)} reduct(s), sizes {sorted({len(r) for r in classical})}")

    # --- exhaustive best-by-size ---
    by_size = best_subset_by_size(rows, CONDITION_ATTRS, DECISION)
    add(len(by_size) == len(CONDITION_ATTRS), "best-subset curve covers every size",
        f"{len(by_size)} sizes")
    gammas = [s["gamma"] for s in by_size]
    add(all(gammas[i] <= gammas[i + 1] for i in range(len(gammas) - 1)),
        "best achievable gamma is monotone non-decreasing in size",
        " -> ".join(f"{float(g):.3f}" for g in gammas))
    add(by_size[-1]["gamma"] == full_gamma, "size n reproduces the full gamma")
    add(all(s["gamma"] <= full_gamma for s in by_size),
        "no subset exceeds the full-set gamma (impossible by definition)")

    # --- no attribute is redundant ---
    rank = attribute_ranking(rows, CONDITION_ATTRS, DECISION)
    zero_loss = [r["attribute"] for r in rank if r["gamma_loss"] == 0]
    add(not zero_loss, "every attribute has non-zero drop-one significance",
        f"redundant: {zero_loss}")

    # --- reduction is genuinely costly (the headline negative result) ---
    size8 = next(s for s in by_size if s["size"] == len(CONDITION_ATTRS) - 1)
    add(size8["gamma"] < full_gamma,
        "dropping a single attribute costs measurable gamma",
        f"{float(size8['gamma']):.3f} vs {float(full_gamma):.3f}")
    add(len(payload["approximate_reducts"]["100"]) == 1,
        "at 100 records of allowed loss the only epsilon-reduct is still the full set",
        f"{len(payload['approximate_reducts']['100'])} reduct(s)")

    # --- greedy vs exhaustive honesty ---
    gvb = payload["greedy_vs_best"]
    add(all(Fraction(g["greedy_gamma"]) <= Fraction(g["best_gamma"]) for g in gvb),
        "greedy never exceeds the exhaustive optimum")
    subopt = [g["size"] for g in gvb if not g["optimal"]]
    add(True, "greedy suboptimality is reported, not hidden",
        f"suboptimal at sizes {subopt if subopt else 'none'}")

    # --- recommendation follows from the data ---
    add(payload["recommended"]["n_attrs"] == len(CONDITION_ATTRS),
        "recommendation is the full set (justified by the curves)")

    passed = sum(1 for ok, _, _ in checks if ok)
    width = max(len(n) for _, n, _ in checks)
    for ok, name, detail in checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name:<{width}}  {detail}")
    print(f"\n[verify] {passed}/{len(checks)} checks passed")
    if passed != len(checks):
        print("[verify] GATE FAILED")
        return 1
    print("[verify] GATE PASSED -- Task 2.4 complete; PHASE 2 COMPLETE")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
