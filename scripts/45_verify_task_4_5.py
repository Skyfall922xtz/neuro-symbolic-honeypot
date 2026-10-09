"""Task 4.5 / gate — verify the metrics consolidation.

The consolidation is the project's single authoritative metrics table. This gate
checks that the artifact exists, that the headline invariants (semantic beats
granular beats static on classification; the adaptive policy beats the static and
stall policies on dwell time and reaches the oracle ceiling; the data is genuinely
ambiguous) hold in the committed numbers, and that the report records them.

Usage:
    python scripts/45_verify_task_4_5.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR, REPORTS_DIR  # noqa: E402
from gnsr.eval.metrics import (  # noqa: E402
    build_consolidated_metrics,
    f1_at_k,
    micro_prf,
    overhead_ratio,
    precision_at_k,
)

OUT = PROCESSED_DIR / "metrics_consolidated.json"
REPORT = REPORTS_DIR / "task_4_5_report.md"


def main() -> int:
    checks: list[tuple[bool, str, str]] = []

    def add(ok: bool, name: str, detail: str = "") -> None:
        checks.append((bool(ok), name, detail))

    add(OUT.exists(), "consolidated metrics artifact written", OUT.name)
    if not OUT.exists():
        return _emit(checks)

    m = json.loads(OUT.read_text(encoding="utf-8"))
    cls = m["classification_full_corpus"]
    amb = m["ambiguity_boundary"]
    cl = m["closed_loop"]

    # --- the pure helpers behave -------------------------------------------
    add(abs(precision_at_k(0.4, 5) - 0.08) < 1e-9, "precision_at_k(0.4,5)==0.08")
    add(abs(f1_at_k(0.4, 5) - 0.133333) < 1e-5, "f1_at_k(0.4,5)~0.1333")
    add(overhead_ratio(10.0, 2.0) == 5.0, "overhead_ratio(10,2)==5")
    add(overhead_ratio(0.0, 0.0) == 0.0, "overhead_ratio(0,0)==0")
    add(overhead_ratio(5.0, 0.0) == float("inf"), "overhead_ratio(5,0)==inf")
    mp = micro_prf(0.2)
    add(mp == {"precision": 0.2, "recall": 0.2, "f1": 0.2},
        "micro_prf collapses to accuracy")

    # --- classification ordering (closed vocabulary) -----------------------
    sem = cls["S"]["closed"]["accuracy_top1"]
    gran = cls["D"]["closed"]["accuracy_top1"]
    stat = cls["A"]["closed"]["accuracy_top1"]
    add(sem > gran > stat,
        "classification ordering: semantic > granular > static (closed)",
        f"{sem:.3f} > {gran:.3f} > {stat:.3f}")

    # --- matched-budget recall is non-decreasing in K ----------------------
    # JSON object keys are strings, so sort them numerically (not lexicographically:
    # "10" < "3" would break the check).
    sane_budget = True
    for arm in cls:
        prev = -1.0
        for k in sorted(cls[arm]["closed"]["containment_at"], key=lambda x: int(x)):
            r = cls[arm]["closed"]["containment_at"][k]
            if r < prev - 1e-9:
                sane_budget = False
            prev = r
    add(sane_budget, "recall@K non-decreasing in K for every arm")

    # --- ambiguity / boundary sane -----------------------------------------
    add(0.0 < amb["pct_certain"] < 1.0,
        "rough-fuzzy boundary: pct_certain is in (0,1)",
        f"{amb['pct_certain']:.3f}")
    add(amb["pct_ambiguous"] > 0.5,
        "majority of records are ambiguous (boundary region)",
        f"{amb['pct_ambiguous']:.3f}")

    # --- closed loop: the adaptive claim -----------------------------------
    adapt = cl["granular adaptive"]
    static = cl["static (expose_system_inventory)"]
    stall = cl["fixed stall"]
    oracle = cl["oracle (upper bound)"]
    add(adapt["mean_dwell_turns"] > static["mean_dwell_turns"],
        "adaptive outlasts static honeypot on dwell",
        f"{adapt['mean_dwell_turns']:.2f} vs {static['mean_dwell_turns']:.2f}")
    add(adapt["mean_dwell_turns"] > stall["mean_dwell_turns"],
        "adaptive outlasts always-stall policy",
        f"{adapt['mean_dwell_turns']:.2f} vs {stall['mean_dwell_turns']:.2f}")
    add(oracle["mean_dwell_turns"] > adapt["mean_dwell_turns"],
        "oracle ceiling above adaptive (gap = classification error)",
        f"{oracle['mean_dwell_turns']:.2f} vs {adapt['mean_dwell_turns']:.2f}")
    # the granular arm should not beat the oracle on coherence (it cannot know the truth)
    add(oracle["coherence_rate"] > adapt["coherence_rate"],
        "oracle more coherent than granular arm",
        f"{oracle['coherence_rate']:.3f} vs {adapt['coherence_rate']:.3f}")

    # --- robustness: ordering holds across the whole sweep -----------------
    sens = m["closed_loop_sensitivity"]
    add(bool(sens), "sensitivity sweep recorded", f"{len(sens)} settings")
    failures = [s for s, row in sens.items()
                if row.get("granular adaptive", 0) <= row.get("static (expose_system_inventory)", 0)]
    add(not failures, "adaptive beats static in EVERY sensitivity setting",
        f"{len(sens) - len(failures)}/{len(sens)}"
        + (f"; failed: {failures}" if failures else ""))
    off = [s for s in sens if s.startswith("repeat=0.0")]
    add(bool(off), "sweep includes repeat=0.0 (penalty switched off)", f"{len(off)} settings")

    # --- latencies non-negative --------------------------------------------
    lat_ok = all(
        cls[a][c]["mean_latency_ms"] >= 0 and cls[a][c]["mean_candidate_size"] >= 0
        for a in cls for c in cls[a]
    )
    add(lat_ok, "all latencies and candidate sizes non-negative")

    # --- determinism of the builder ----------------------------------------
    # JSON keys are always strings, so compare via re-serialisation rather than the
    # raw structures (the builder uses int keys for K in containment_at etc.).
    m2 = build_consolidated_metrics()
    add(json.dumps(m2, sort_keys=True) == json.dumps(m, sort_keys=True),
        "consolidation is deterministic (rebuild == artifact)")

    # --- report ------------------------------------------------------------
    add(REPORT.exists() and REPORT.stat().st_size > 3000,
        "Task 4.5 report written", REPORT.name)
    text = REPORT.read_text(encoding="utf-8") if REPORT.exists() else ""
    low = text.lower()
    for token in ("headline", "precision", "recall", "f1", "ambiguity",
                  "closed loop", "overhead", "adaptive", "semantic"):
        add(token in low, f"report documents '{token}'")

    return _emit(checks)


def _emit(checks: list[tuple[bool, str, str]]) -> int:
    passed = sum(1 for ok, _, _ in checks if ok)
    width = max(len(nm) for _, nm, _ in checks)
    for ok, name, detail in checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name:<{width}}  {detail}")
    print(f"\n[verify] {passed}/{len(checks)} checks passed")
    if passed != len(checks):
        print("[verify] GATE FAILED")
        return 1
    print("[verify] GATE PASSED -- Task 4.5 complete")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
