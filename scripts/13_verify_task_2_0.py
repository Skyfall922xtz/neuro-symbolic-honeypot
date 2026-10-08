"""Task 2.0 / gate — verify the rough-set core on the real behaviour subset.

Usage:
    python scripts/13_verify_task_2_0.py
"""

from __future__ import annotations

import csv
import sys
from fractions import Fraction
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR, REPORTS_DIR  # noqa: E402
from gnsr.granular.rough_sets import (  # noqa: E402
    boundary_region,
    core,
    gamma,
    indiscernibility_classes,
    lower_approximation,
    positive_region,
    reducts,
    upper_approximation,
)

CSV_PATH = PROCESSED_DIR / "behavior_dataset.csv"
REPORT_PATH = REPORTS_DIR / "task_2_0_report.md"
ATTRS = ["executor", "platform", "elevation_required", "has_network",
         "has_pipe_or_redirect", "has_path", "command_length_bucket"]
DECISION = "technique_id"


def _subset() -> list[dict]:
    with CSV_PATH.open(encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    counts: dict[str, int] = {}
    for r in rows:
        counts[r[DECISION]] = counts.get(r[DECISION], 0) + 1
    top = sorted(counts, key=lambda t: (-counts[t], t))[:6]
    out: list[dict] = []
    for t in top:
        picked = sorted((r for r in rows if r[DECISION] == t),
                        key=lambda r: (r["test_guid"] or "", r["test_name"] or ""))
        out.extend(picked[:10])
    return out


def main() -> int:
    if not CSV_PATH.exists():
        print(f"[verify] missing {CSV_PATH} -- run scripts/07_build_behavior_dataset.py")
        return 1

    rows = _subset()
    checks: list[tuple[bool, str, str]] = []

    def add(ok: bool, name: str, detail: str = "") -> None:
        checks.append((bool(ok), name, detail))

    classes = indiscernibility_classes(rows, ATTRS)
    full = gamma(rows, ATTRS, DECISION)
    reds = reducts(rows, ATTRS, DECISION)
    c = core(rows, ATTRS, DECISION)
    pos = positive_region(rows, ATTRS, DECISION)
    targets = sorted({r[DECISION] for r in rows})

    add(len(rows) == 60, "subset universe == 60", f"got {len(rows)}")
    add(len(classes) > 1, "more than one equivalence class", f"{len(classes)} classes")
    add(sum(len(cl) for cl in classes) == len(rows), "classes partition the universe")

    # real ambiguity must exist -> the thesis premise is not vacuous
    add(Fraction(0, 1) < full < Fraction(1, 1),
        "0 < gamma(C,D) < 1 (genuine ambiguity)", f"gamma={full} = {float(full):.3f}")
    add(pos <= set(range(len(rows))), "POS subset of U")

    for t in targets:
        lo = lower_approximation(rows, ATTRS, DECISION, t)
        up = upper_approximation(rows, ATTRS, DECISION, t)
        bn = boundary_region(rows, ATTRS, DECISION, t)
        if not (lo <= up and bn == up - lo):
            add(False, f"lower/upper/boundary consistent for {t}", f"lo={len(lo)} up={len(up)}")
            break
    else:
        add(True, "lower/upper/boundary consistent for every technique")

    add(bool(reds), "at least one reduct found", f"{len(reds)} reduct(s)")
    add(all(gamma(rows, sorted(r), DECISION) == full for r in reds),
        "every reduct preserves gamma(C,D)")
    add(bool(c), "core is non-empty")
    add(all(c <= set(r) for r in reds), "core is a subset of every reduct")
    add(all(len(r) <= len(ATTRS) for r in reds), "reducts are not larger than C")

    add(REPORT_PATH.exists(), "report emitted", str(REPORT_PATH.name))

    passed = sum(1 for ok, _, _ in checks if ok)
    width = max(len(n) for _, n, _ in checks)
    for ok, name, detail in checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name:<{width}}  {detail}")
    print(f"\n[verify] {passed}/{len(checks)} checks passed")
    if passed != len(checks):
        print("[verify] GATE FAILED")
        return 1
    print("[verify] GATE PASSED -- Task 2.0 complete (thesis core de-risked)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
