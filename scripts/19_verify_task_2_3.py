"""Task 2.3 / gate — verify the rough/fuzzy approximation layer.

Usage:
    python scripts/19_verify_task_2_3.py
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
from gnsr.granular.fuzzy_sets import (  # noqa: E402
    beta_sweep,
    boundary_region,
    lower_approximation,
    membership_table,
    record_verdicts,
    upper_approximation,
    verdict_summary,
)

TABLE = PROCESSED_DIR / "behavior_table.csv"
OUT = PROCESSED_DIR / "approximations.json"
REPORT = REPORTS_DIR / "task_2_3_report.md"
DECISION = "technique_id"


def main() -> int:
    for p in (TABLE, OUT, REPORT):
        if not p.exists():
            print(f"[verify] missing {p.name} -- run scripts/18_build_approximations.py")
            return 1

    with TABLE.open(encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    payload = json.loads(OUT.read_text(encoding="utf-8"))
    memberships = membership_table(rows, CONDITION_ATTRS, DECISION)

    checks: list[tuple[bool, str, str]] = []

    def add(ok: bool, name: str, detail: str = "") -> None:
        checks.append((bool(ok), name, detail))

    # --- membership sanity ---
    all_mu_ok = all(Fraction(0) < mu <= Fraction(1)
                    for m in memberships.values() for mu in m.values())
    add(all_mu_ok, "every membership is in (0, 1]")
    add(set(memberships) == {r[DECISION] for r in rows},
        "membership table covers every decision value",
        f"{len(memberships)} targets")

    # --- the defining rough-set property, at every valid beta ---
    betas = (Fraction(1), Fraction(9, 10), Fraction(3, 4), Fraction(2, 3), Fraction(3, 5))
    violations = 0
    for beta in betas:
        for m in memberships.values():
            lo = lower_approximation(m, beta)
            up = upper_approximation(m, beta)
            if not lo <= up:
                violations += 1
            if boundary_region(m, beta) != up - lo:
                violations += 1
    add(violations == 0, "lower subset of upper and BN == upper - lower, for all valid beta",
        f"{violations} violations")

    # --- beta = 1 must reduce to the classic rough set ---
    classic_ok = True
    for m in memberships.values():
        lo = lower_approximation(m, Fraction(1))
        if any(m[i] != 1 for i in lo):
            classic_ok = False
            break
    add(classic_ok, "beta = 1.0 lower contains only fully-pure granules")

    # --- invalid beta is rejected, not silently accepted ---
    try:
        lower_approximation({0: Fraction(1, 2)}, Fraction(1, 2))
        add(False, "beta <= 1/2 is rejected", "no error raised")
    except ValueError:
        add(True, "beta <= 1/2 is rejected")

    # --- beta sweep monotonicity ---
    sweep = beta_sweep(rows, CONDITION_ATTRS, DECISION)
    lowers = [s["lower_total"] for s in sweep]
    uppers = [s["upper_total"] for s in sweep]
    add(all(lowers[i] <= lowers[i + 1] for i in range(len(lowers) - 1)),
        "lower approximation grows as beta relaxes", " -> ".join(map(str, lowers)))
    add(all(uppers[i] >= uppers[i + 1] for i in range(len(uppers) - 1)),
        "upper approximation shrinks as beta relaxes", " -> ".join(map(str, uppers)))

    # --- verdicts ---
    vsum = verdict_summary(record_verdicts(rows, memberships))
    add(vsum["records"] == len(rows), "every record gets a verdict", f"{vsum['records']}")
    add(vsum["certain"] + vsum["ambiguous"] == len(rows), "certain + ambiguous == records")
    add(0 < vsum["pct_certain"] < 1, "both certain and ambiguous evidence exist",
        f"{vsum['pct_certain']:.1%} certain")
    add(vsum["max_candidates"] > 1, "genuinely ambiguous records exist",
        f"max {vsum['max_candidates']} candidates")

    # --- artifact agrees with recomputation ---
    add(payload["beta_sweep"][0]["lower_total"] == lowers[0],
        "approximations.json matches recomputation")

    passed = sum(1 for ok, _, _ in checks if ok)
    width = max(len(n) for _, n, _ in checks)
    for ok, name, detail in checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name:<{width}}  {detail}")
    print(f"\n[verify] {passed}/{len(checks)} checks passed")
    if passed != len(checks):
        print("[verify] GATE FAILED")
        return 1
    print("[verify] GATE PASSED -- Task 2.3 complete")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
