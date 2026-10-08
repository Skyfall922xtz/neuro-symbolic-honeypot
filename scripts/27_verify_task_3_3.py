"""Task 3.3 / gate — verify the granular + knowledge-graph reasoning engine.

Usage:
    python scripts/27_verify_task_3_3.py
"""

from __future__ import annotations

import csv
import sys
from fractions import Fraction
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR, REPORTS_DIR  # noqa: E402
from gnsr.granular.behavior_table import CONDITION_ATTRS, to_decision_row  # noqa: E402
from gnsr.reasoning.granular_engine import (  # noqa: E402
    DEFAULT_MIN_GRANULE_SIZE,
    KnowledgeGraphView,
    ReferenceIndex,
    classify,
    score_granules,
    verdict_from_scores,
)

TABLE = PROCESSED_DIR / "behavior_table.csv"
DATASET = PROCESSED_DIR / "behavior_dataset.csv"
REPORT = REPORTS_DIR / "task_3_3_report.md"


def _rows(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def main() -> int:
    checks: list[tuple[bool, str, str]] = []

    def add(ok: bool, name: str, detail: str = "") -> None:
        checks.append((bool(ok), name, detail))

    table = _rows(TABLE)
    dataset = _rows(DATASET)
    train = [r for r in table if r.get("split") == "train"]
    test = [r for r in dataset if r.get("split") == "test"]

    ref = ReferenceIndex.build(train, CONDITION_ATTRS, "technique_id")
    kg = KnowledgeGraphView.load(PROCESSED_DIR)

    # --- no leakage ---------------------------------------------------------
    add(all(r.get("split") == "train" for r in ref.rows),
        "reference granules are built from TRAIN rows only",
        f"{len(ref.rows)} rows")
    add(len(ref.granules) > 0, "granules were built", f"{len(ref.granules)} granules")
    add(all(g.attrs == tuple(CONDITION_ATTRS) for g in ref.granules),
        "granules use exactly the 9 condition attributes")

    # --- weights ------------------------------------------------------------
    add(set(ref.weights) == set(CONDITION_ATTRS), "every attribute is weighted")
    add(all(w > 0 for w in ref.weights.values()), "all weights are strictly positive")
    top_attr = max(ref.weights, key=lambda a: ref.weights[a])
    add(ref.weights[top_attr] > min(ref.weights.values()),
        "weights are data-driven, not uniform", f"top={top_attr}")

    # --- similarity ---------------------------------------------------------
    key0 = ref.key_of(0)
    add(ref.similarity(key0, 0) == Fraction(1), "identical vector has similarity 1")
    add(ref.similarity({a: "__nope__" for a in CONDITION_ATTRS}, 0) == Fraction(0),
        "disjoint vector has similarity 0")

    # --- verdict structure --------------------------------------------------
    v = classify(key0, ref, kg)
    add(v.verdict in ("certain", "ambiguous", "unknown"), "verdict is a known label", v.verdict)
    add(set(v.lower) <= set(v.upper), "lower (certain) is a subset of upper (possible)")
    add(all(mu >= v.consensus[t] - Fraction(1, 10**9) for t, mu in v.memberships.items()),
        "possibility >= consensus for every candidate")
    add(all(g["size"] >= DEFAULT_MIN_GRANULE_SIZE for g in v.matched_granules),
        "no singleton granule is used as evidence",
        f"min size {min((g['size'] for g in v.matched_granules), default=0)}")
    add(classify(key0, ref, kg).ranked == v.ranked, "classification is deterministic")

    # --- unseen input does not crash ---------------------------------------
    junk = classify({a: "__nope__" for a in CONDITION_ATTRS}, ref, kg)
    add(junk.verdict == "unknown" and junk.upper == [],
        "an unseen attribute vector degrades to 'unknown', not an exception")

    # --- held-out behaviour -------------------------------------------------
    scored = [(r["technique_id"], score_granules(to_decision_row(r), ref)) for r in test]
    n = len(scored)
    n_tech = len({r["technique_id"] for r in train})
    hit1 = hit_upper = 0
    sizes = []
    unresolved: set[str] = set()
    cross_ok = True
    for true, sc in scored:
        vv = verdict_from_scores({}, sc, ref, kg)
        ranked = [t for t, _ in vv.ranked]
        hit1 += true == (ranked[0] if ranked else None)
        hit_upper += true in set(vv.upper)
        sizes.append(len(vv.upper))
        unresolved |= {t for t in vv.upper if kg.name(t) is None}
        if vv.cross_goal and not (vv.verdict == "ambiguous" and len(vv.tactics) > 1):
            cross_ok = False

    mean_upper = sum(sizes) / n if n else 0.0
    random_top1 = 1 / n_tech
    random_upper = mean_upper / n_tech if n_tech else 0.0

    add(not unresolved, "every candidate resolves to a known ATT&CK technique",
        f"{len(unresolved)} unresolved")
    add(hit1 / n > random_top1, "held-out top-1 beats the random baseline",
        f"{hit1 / n:.1%} vs {random_top1:.2%}")
    add(hit_upper / n > random_upper,
        "held-out candidate-set containment beats the same-size random baseline",
        f"{hit_upper / n:.1%} vs {random_upper:.1%}")
    add(cross_ok, "cross_goal is set only for ambiguous, multi-tactic verdicts")
    add(0 < mean_upper < n_tech, "candidate sets are non-trivial and bounded",
        f"mean {mean_upper:.1f} of {n_tech}")

    # --- artifact -----------------------------------------------------------
    add(REPORT.exists() and REPORT.stat().st_size > 1000,
        "Task 3.3 report was written", REPORT.name)

    passed = sum(1 for ok, _, _ in checks if ok)
    width = max(len(nm) for _, nm, _ in checks)
    for ok, name, detail in checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name:<{width}}  {detail}")
    print(f"\n[verify] {passed}/{len(checks)} checks passed")
    if passed != len(checks):
        print("[verify] GATE FAILED")
        return 1
    print("[verify] GATE PASSED -- Task 3.3 complete")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
