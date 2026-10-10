"""Task 4.4 / gate — verify the closed-loop evaluation.

The claim under test is that an adaptive response policy prolongs attacker engagement. This
gate checks that the artifact supports it and — more importantly — that the claim is not an
artefact of the suspicion dynamics: the ordering must hold across the whole sensitivity
sweep, including with the repeat penalty switched off.

Usage:
    python scripts/43_verify_task_4_4.py
"""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR, REPORTS_DIR  # noqa: E402
from gnsr.eval.closed_loop import (  # noqa: E402
    FixedStallController,
    GranularController,
    OracleController,
    StaticController,
    run_closed_loop,
)
from gnsr.eval.replay import load_sessions  # noqa: E402
from gnsr.granular.behavior_table import to_decision_row  # noqa: E402
from gnsr.honeypot.response import FamilyProfiles  # noqa: E402
from gnsr.reasoning.granular_engine import KnowledgeGraphView  # noqa: E402

OUT = PROCESSED_DIR / "closed_loop.json"
REPORT = REPORTS_DIR / "task_4_4_report.md"
DATASET = PROCESSED_DIR / "behavior_dataset.csv"
SESSIONS = PROCESSED_DIR / "replay_sessions.json"


def main() -> int:
    checks: list[tuple[bool, str, str]] = []

    def add(ok: bool, name: str, detail: str = "") -> None:
        checks.append((bool(ok), name, detail))

    add(OUT.exists(), "closed-loop artifact written", OUT.name)
    if not OUT.exists():
        return _emit(checks)
    data = json.loads(OUT.read_text(encoding="utf-8"))
    ctrls = data.get("controllers", {})
    tactic = data.get("controllers_tactic", {})

    add(bool(tactic), "tactic-coherence results recorded", f"{len(tactic)} arms")

    # --- every arm present ---------------------------------------------------
    for label in ("static", "fixed stall", "granular adaptive", "oracle"):
        key = next((k for k in ctrls if k.startswith(label)), None)
        add(key is not None, f"controller present: {label}", key or "MISSING")

    static_key = next((k for k in ctrls if k.startswith("static")), None)
    adapt = ctrls.get("granular adaptive")
    oracle = next((v for k, v in ctrls.items() if k.startswith("oracle")), None)

    # --- metrics sane --------------------------------------------------------
    for name, res in ctrls.items():
        ok = (0.0 <= res["completion_rate"] <= 1.0 and 0.0 <= res["abandon_rate"] <= 1.0
              and 0.0 <= res["coherence_rate"] <= 1.0 and res["mean_dwell_turns"] >= 0)
        add(ok, f"metrics in range: {name}")

    # --- every arm runs the SAME classifier ---------------------------------
    # the ablation isolates the RESPONSE policy; if an arm skipped classification the
    # comparison would silently become "reasoning vs not reasoning"
    for name, res in ctrls.items():
        add(res["mean_intelligence_yield"] > 0,
            f"arm classifies observations: {name}",
            f"{res['mean_intelligence_yield']:.2f} TTPs")

    # --- the core claim ------------------------------------------------------
    add(adapt["mean_dwell_turns"] > ctrls[static_key]["mean_dwell_turns"],
        "adaptive outlasts the static honeypot on dwell time",
        f"{adapt['mean_dwell_turns']:.2f} vs {ctrls[static_key]['mean_dwell_turns']:.2f}")
    stall_key = next((k for k in ctrls if k.startswith("fixed stall")), None)
    if stall_key:
        add(adapt["mean_dwell_turns"] > ctrls[stall_key]["mean_dwell_turns"],
            "adaptive outlasts the degenerate always-stall policy",
            f"{adapt['mean_dwell_turns']:.2f} vs {ctrls[stall_key]['mean_dwell_turns']:.2f}")
    if oracle:
        # Under FAMILY coherence the oracle is not a ceiling: it is handed the same
        # observable field the honeypot reads, and the catalogue has one action per family,
        # so the two compute the same thing. Assert that circularity rather than dressing it
        # up as a result.
        gap = oracle["mean_dwell_turns"] - adapt["mean_dwell_turns"]
        add(abs(gap) < 0.25,
            "family coherence is CIRCULAR: oracle and adaptive are within noise",
            f"gap {gap:+.2f} turns ({oracle['mean_dwell_turns']:.2f} vs "
            f"{adapt['mean_dwell_turns']:.2f})")

    # --- the meaningful criterion: coherence must be INFERRED -----------------
    if tactic:
        t_static = next((v for k, v in tactic.items() if k.startswith("static")), None)
        t_adapt = tactic.get("granular adaptive")
        t_oracle = next((v for k, v in tactic.items() if k.startswith("oracle")), None)
        t_stall = next((v for k, v in tactic.items() if k.startswith("fixed stall")), None)

        if t_adapt and t_static:
            add(t_adapt["mean_dwell_turns"] > t_static["mean_dwell_turns"],
                "TACTIC: adaptive still outlasts the static honeypot",
                f"{t_adapt['mean_dwell_turns']:.2f} vs {t_static['mean_dwell_turns']:.2f}")
        if t_adapt and t_stall:
            add(t_adapt["mean_dwell_turns"] > t_stall["mean_dwell_turns"],
                "TACTIC: adaptive outlasts the always-stall policy",
                f"{t_adapt['mean_dwell_turns']:.2f} vs {t_stall['mean_dwell_turns']:.2f}")
        if t_adapt and t_oracle:
            gap = t_oracle["mean_dwell_turns"] - t_adapt["mean_dwell_turns"]
            reach = t_adapt["mean_dwell_turns"] / t_oracle["mean_dwell_turns"]
            add(gap > 1.0,
                "TACTIC: the oracle is a REAL ceiling with headroom",
                f"gap {gap:+.2f} turns ({t_oracle['mean_dwell_turns']:.2f} vs "
                f"{t_adapt['mean_dwell_turns']:.2f}); adaptive reaches {reach:.0%}")
            add(t_oracle["coherence_rate"] > 0.9,
                "TACTIC: an oracle that knows the objective is near-perfectly coherent",
                f"{t_oracle['coherence_rate']:.1%}")
            add(t_adapt["coherence_rate"] < t_oracle["coherence_rate"] - 0.2,
                "TACTIC: the adaptive arm's coherence is limited by classification error",
                f"{t_adapt['coherence_rate']:.1%} vs {t_oracle['coherence_rate']:.1%}")

    # --- robustness: the ordering must survive the whole sweep --------------
    sens = data.get("sensitivity", {})
    add(bool(sens), "sensitivity sweep recorded", f"{len(sens)} settings")
    failures = []
    for setting, row in sens.items():
        sk = next((k for k in row if k.startswith("static")), None)
        if sk and row.get("granular adaptive", 0) <= row[sk]:
            failures.append(setting)
    add(not failures, "adaptive beats static in EVERY sensitivity setting",
        f"{len(sens) - len(failures)}/{len(sens)}" + (f"; failed: {failures}" if failures else ""))
    off = [s for s in sens if s.startswith("repeat=0.0")]
    add(bool(off), "sweep includes repeat=0.0 (the penalty switched off)", f"{len(off)} settings")

    tsens = data.get("sensitivity_tactic", {})
    add(bool(tsens), "tactic-coherence sensitivity sweep recorded", f"{len(tsens)} settings")
    tfail = []
    for setting, row in tsens.items():
        sk = next((k for k in row if k.startswith("static")), None)
        if sk and row.get("granular adaptive", 0) <= row[sk]:
            tfail.append(setting)
    add(not tfail, "TACTIC: adaptive beats static in every sensitivity setting",
        f"{len(tsens) - len(tfail)}/{len(tsens)}"
        + (f"; failed: {tfail}" if tfail else ""))

    # --- determinism ---------------------------------------------------------
    with DATASET.open(encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    train = [to_decision_row(r) for r in rows if r.get("split") == "train"]
    sessions = load_sessions(SESSIONS)
    kg = KnowledgeGraphView.load(PROCESSED_DIR)
    profiles = FamilyProfiles.build(train)

    a = run_closed_loop(sessions, GranularController(profiles, kg=kg), train)
    b = run_closed_loop(sessions, GranularController(profiles, kg=kg), train)
    a.pop("results"), b.pop("results")
    add(a == b, "closed loop is deterministic across runs")

    # a static controller must be unable to react: its action never varies
    sres = run_closed_loop(sessions, StaticController("stall", profiles=profiles, kg=kg),
                           train)
    actions = {t["action"] for r in sres["results"] for t in r["turns"]}
    add(actions == {"stall"}, "a static controller never varies its action", str(sorted(actions)))

    ores = run_closed_loop(sessions, OracleController(profiles=profiles, kg=kg), train)
    add(ores["coherence_rate"] > a["coherence_rate"],
        "the oracle is more coherent than the granular arm",
        f"{ores['coherence_rate']:.1%} vs {a['coherence_rate']:.1%}")

    # --- report --------------------------------------------------------------
    add(REPORT.exists() and REPORT.stat().st_size > 1500, "Task 4.4 report written", REPORT.name)
    text = REPORT.read_text(encoding="utf-8") if REPORT.exists() else ""
    low = text.lower()
    add("open loop" in low, "report explains why the closed loop was needed")
    add("coherence" in low, "report documents the suspicion mechanism")
    add("sensitivity" in low or "robustness" in low, "report carries the robustness sweep")
    add("oracle" in low, "report places the result against the oracle ceiling")
    add("circular" in low, "report labels the family-coherence mode as circular")
    add("infer" in low, "report explains that tactic coherence requires inference")
    add("same classifier" in low or "same classifier and differs only" in low,
        "report states that only the response policy varies")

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
    print("[verify] GATE PASSED -- Task 4.4 complete")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
