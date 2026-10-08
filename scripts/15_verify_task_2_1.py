"""Task 2.1 / gate — verify the coarsened decision table.

Usage:
    python scripts/15_verify_task_2_1.py
"""

from __future__ import annotations

import csv
import sys
from collections import Counter
from fractions import Fraction
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR, REPORTS_DIR  # noqa: E402
from gnsr.granular.behavior_table import CONDITION_ATTRS, FAMILIES, TABLE_COLUMNS  # noqa: E402
from gnsr.granular.rough_sets import gamma, indiscernibility_classes  # noqa: E402

TABLE = PROCESSED_DIR / "behavior_table.csv"
REPORT = REPORTS_DIR / "task_2_1_report.md"
DECISION = "technique_id"

EXPECTED_ROWS = 1878
EXPECTED_TECHNIQUES = 344


def main() -> int:
    if not TABLE.exists():
        print(f"[verify] missing {TABLE} -- run scripts/14_build_behavior_table.py")
        return 1

    with TABLE.open(encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    checks: list[tuple[bool, str, str]] = []

    def add(ok: bool, name: str, detail: str = "") -> None:
        checks.append((bool(ok), name, detail))

    # --- shape ---
    add(list(rows[0].keys()) == TABLE_COLUMNS, "table columns match contract")
    add(len(rows) == EXPECTED_ROWS, f"row count == {EXPECTED_ROWS}", f"got {len(rows)}")
    techniques = {r[DECISION] for r in rows}
    add(len(techniques) == EXPECTED_TECHNIQUES,
        f"distinct techniques == {EXPECTED_TECHNIQUES}", f"got {len(techniques)}")
    add(all(r[a] != "" for r in rows for a in CONDITION_ATTRS),
        "no empty values in condition attributes")

    # --- coarsening actually happened ---
    fams = {r["binary_family"] for r in rows}
    raw_card = len({r["primary_binary"] for r in rows})
    add(fams <= set(FAMILIES), "all families are declared")
    add(len(fams) <= 15, "binary_family is genuinely coarsened", f"{len(fams)} families from {raw_card} raw values")
    add(raw_card > 100, "raw primary_binary is genuinely high-cardinality",
        f"{raw_card} distinct values")

    # Singleton FRACTION, not an absolutist zero: a small family may legitimately
    # hold a single record. The claim is that coarsening collapses the fraction.
    raw_classes = indiscernibility_classes(rows, ["primary_binary"])
    raw_singleton_records = sum(len(c) for c in raw_classes if len(c) == 1)
    raw_frac = raw_singleton_records / len(rows)

    fam_classes = indiscernibility_classes(rows, ["binary_family"])
    fam_singleton_records = sum(len(c) for c in fam_classes if len(c) == 1)
    fam_frac = fam_singleton_records / len(rows)

    add(raw_frac > 0.10, "raw primary_binary isolates many records in singletons",
        f"{raw_frac:.1%} of records")
    add(fam_frac < 0.01, "binary_family singleton fraction < 1%", f"{fam_frac:.2%} of records")
    add(fam_frac < raw_frac / 10, "coarsening cuts singleton fraction by >10x",
        f"{raw_frac:.1%} -> {fam_frac:.2%}")
    add(len(fam_classes) < len(raw_classes), "coarsening reduces granule count",
        f"{len(raw_classes)} -> {len(fam_classes)}")

    # --- artifacts represented, not dropped ---
    counts = Counter(r["binary_family"] for r in rows)
    add(counts["unresolved_input"] > 0, "Atomic Red Team placeholders labelled",
        f"{counts['unresolved_input']} records")
    add(counts["script_construct"] > 0, "shell/PowerShell constructs labelled",
        f"{counts['script_construct']} records")

    # --- other attributes coarsened ---
    add(len({r["platform_group"] for r in rows}) <= 5, "platform_group coarsened",
        f"{len({r['platform_group'] for r in rows})} groups")
    add({r["arg_count_bucket"] for r in rows} <= {"0", "1-2", "3-5", "6-10", "11+", "unknown"},
        "arg_count_bucket values valid")

    # --- rough-set sanity on the coarsened table ---
    g = gamma(rows, CONDITION_ATTRS, DECISION)
    add(Fraction(0, 1) < g < Fraction(1, 1),
        "0 < gamma(C,D) < 1 on the coarsened table", f"gamma={g} = {float(g):.3f}")
    add(REPORT.exists(), "report emitted", REPORT.name)

    passed = sum(1 for ok, _, _ in checks if ok)
    width = max(len(n) for _, n, _ in checks)
    for ok, name, detail in checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name:<{width}}  {detail}")
    print(f"\n[verify] {passed}/{len(checks)} checks passed")
    if passed != len(checks):
        print("[verify] GATE FAILED")
        return 1
    print("[verify] GATE PASSED -- Task 2.1 complete")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
