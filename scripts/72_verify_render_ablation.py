#!/usr/bin/env python3
"""Gate for the P1 canned-vs-rendered ablation — the decision-preservation invariant.

The renderer sits BEHIND the granular decision, so however actively it renders, the
closed-loop deception dynamics must not move. This gate is deterministic and OFFLINE
(it drives no model): it runs the frozen replay twice — once with the reply text left
as the canonical surface, once with it replaced by a tagged stand-in for "the model
rephrased it" — and asserts every closed-loop metric is bit-identical. A nonzero delta
would mean the render seam leaked into the decision path, which the architecture forbids.

Run with:
    python scripts/72_verify_render_ablation.py
"""

from __future__ import annotations

import csv
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from gnsr.common.paths import PROCESSED_DIR  # noqa: E402
from gnsr.eval.closed_loop import GranularController, run_closed_loop  # noqa: E402
from gnsr.eval.replay import load_sessions  # noqa: E402
from gnsr.granular.behavior_table import to_decision_row  # noqa: E402
from gnsr.honeypot.response import FamilyProfiles  # noqa: E402
from gnsr.reasoning.granular_engine import KnowledgeGraphView  # noqa: E402

SESSIONS = PROCESSED_DIR / "replay_sessions.json"
DATASET = PROCESSED_DIR / "behavior_dataset.csv"

METRICS = ["mean_dwell_turns", "completion_rate", "abandon_rate",
           "mean_final_suspicion", "mean_coherent_turns", "coherence_rate",
           "mean_intelligence_yield", "mean_uncertainty_reduction",
           "mean_candidate_reduction", "contradiction_rate", "mean_final_survivors"]


def load_train_rows() -> list[dict]:
    with DATASET.open(encoding="utf-8", newline="") as fh:
        return [to_decision_row(r) for r in csv.DictReader(fh) if r.get("split") == "train"]


def main() -> int:
    train_rows = load_train_rows()
    kg = KnowledgeGraphView.load(PROCESSED_DIR)
    profiles = FamilyProfiles.build(train_rows)
    sessions = load_sessions(SESSIONS)

    control = run_closed_loop(sessions, GranularController(profiles, kg), train_rows)
    rendered = run_closed_loop(
        sessions, GranularController(profiles, kg), train_rows,
        render=lambda command, action:
            f"[rendered action={action}] reply text never feeds the decision")

    deltas = {k: abs(rendered.get(k, 0.0) - control.get(k, 0.0)) for k in METRICS}
    worst = max(deltas.values()) if deltas else 0.0
    failed = 0
    for k, d in deltas.items():
        ok = d == 0.0
        if not ok:
            failed += 1
        print(f"  [{'ok  ' if ok else 'FAIL'}] {k}: |delta| = {d}")

    print(f"\n  control dwell {control['mean_dwell_turns']:.3f} turns, "
          f"yield {control['mean_intelligence_yield']:.3f} TTPs; "
          f"max |delta| = {worst}")
    print(f"  {'DECISION PRESERVED — rendering changes no closed-loop metric' if failed == 0 else 'DECISION PERTURBED'}")

    # The ablation also pins the renderer is SAFE on live replies; that check needs the
    # model endpoint and lives in gate 70 (rendered-engine zero tells) + 71 (leak-free).
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
