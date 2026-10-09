"""Task 4.4 — closed-loop evaluation: does the response actually change the attacker?

Compares honeypot controllers over the SAME scripted attackers, but now with consequences.
The question the open-loop replay could not ask: does an adaptive response keep the attacker
engaged longer and teach the defender more than a fixed one?

Usage:
    python scripts/42_run_closed_loop.py
    python scripts/42_run_closed_loop.py --report
"""

from __future__ import annotations

import argparse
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

DATASET = PROCESSED_DIR / "behavior_dataset.csv"
SESSIONS = PROCESSED_DIR / "replay_sessions.json"
OUT = PROCESSED_DIR / "closed_loop.json"
REPORT = REPORTS_DIR / "task_4_4_report.md"

METRIC_ROWS = [
    ("mean_dwell_turns", "dwell time (turns)", "{:.2f}"),
    ("completion_rate", "attacker completed its objective", "{:.1%}"),
    ("abandon_rate", "attacker abandoned early", "{:.1%}"),
    ("coherence_rate", "responses coherent with true behaviour", "{:.1%}"),
    ("mean_final_suspicion", "final attacker suspicion", "{:.3f}"),
    ("mean_candidate_reduction", "candidate-set narrowing (TTPs)", "{:.2f}"),
    ("mean_final_survivors", "surviving candidates at end", "{:.1f}"),
    ("mean_intelligence_yield", "intelligence yield (distinct TTPs)", "{:.2f}"),
]


def build_controllers(train_rows, kg, profiles):
    return [
        StaticController("expose_system_inventory", profiles=profiles, kg=kg),
        FixedStallController(profiles=profiles, kg=kg),
        GranularController(profiles, kg=kg),
        OracleController(profiles=profiles, kg=kg),
    ]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--report", action="store_true")
    args = ap.parse_args()

    if args.report:
        write_report()
        return 0

    with DATASET.open(encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    train = [to_decision_row(r) for r in rows if r.get("split") == "train"]
    sessions = load_sessions(SESSIONS)
    kg = KnowledgeGraphView.load(PROCESSED_DIR)
    profiles = FamilyProfiles.build(train)

    out: dict = {"controllers": {}}
    for ctrl in build_controllers(train, kg, profiles):
        res = run_closed_loop(sessions, ctrl, train)
        out["controllers"][ctrl.name] = {k: v for k, v in res.items() if k != "results"}
        # Per-session summaries for every session, but the full per-turn transcript only for
        # a small deterministic exemplar set — keeping all 253x4 transcripts made the
        # artifact 3 MB, which is not worth committing for evidence nobody reads turn by turn.
        out.setdefault("detail", {})[ctrl.name] = [
            {k: v for k, v in r.items() if k != "turns"} for r in res["results"]
        ]
        out.setdefault("exemplars", {})[ctrl.name] = res["results"][:8]
        print(f"[4.4] {ctrl.name:<34} dwell={res['mean_dwell_turns']:.2f} "
              f"complete={res['completion_rate']:.1%} coherent={res['coherence_rate']:.1%} "
              f"intel={res['mean_intelligence_yield']:.2f}")

    # --- sensitivity: the repeat penalty is the term that could be accused of rigging the
    # comparison in the adaptive arm's favour, so the ordering must be shown to survive
    # turning it off, and to survive other dynamics settings.
    out["sensitivity"] = {}
    for repeat in (0.0, 0.05, 0.10, 0.20):
        for rise, fall in ((0.20, 0.12), (0.34, 0.12), (0.50, 0.12)):
            row = {}
            for ctrl in build_controllers(train, kg, profiles):
                res = run_closed_loop(sessions, ctrl, train, repeat=repeat,
                                      rise=rise, fall=fall)
                row[ctrl.name] = round(res["mean_dwell_turns"], 4)
            out["sensitivity"][f"repeat={repeat},rise={rise}"] = row
            static_key = next(k for k in row if k.startswith("static"))
            flag = "OK " if row["granular adaptive"] > row[static_key] else "FAIL"
            print(f"[4.4] sensitivity {flag} repeat={repeat:<4} rise={rise:<4} "
                  f"adaptive={row['granular adaptive']:.2f} static={row[static_key]:.2f}")

    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(out, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(f"[4.4] wrote {OUT.name}")
    return 0


def write_report() -> None:
    if not OUT.exists():
        raise SystemExit("run the evaluation first (no closed_loop.json)")
    data = json.loads(OUT.read_text(encoding="utf-8"))
    ctrls = data["controllers"]

    lines = ["# Task 4.4 — Closed-loop evaluation\n"]
    lines.append(
        "The Task 4.1 replay is an **open loop**: the response never changes what the attacker "
        "does next, so dwell time and engagement were only ever measurable as *intent*. Here a "
        "deterministic attacker **reacts** to the response, so the response has consequences.\n")
    lines.append(
        "**Mechanism.** After each turn the attacker updates a suspicion score on "
        "*coherence* — whether the honeypot's action targets the behaviour the attacker is "
        "ACTUALLY exhibiting. A correct verdict yields a coherent response and suspicion "
        "decays; a wrong verdict yields a response aimed at the wrong behaviour and suspicion "
        "rises. Repeating the same action also raises suspicion, because a real system varies "
        "its output. The attacker abandons at suspicion ≥ 1.0.\n")
    lines.append("Everything is deterministic — no RNG — so a difference between controllers "
                 "is attributable to the controller.\n")

    header = "| controller | " + " | ".join(lbl for _, lbl, _ in METRIC_ROWS) + " |"
    lines.append(header)
    lines.append("|" + "---|" * (len(METRIC_ROWS) + 1))
    for name, res in ctrls.items():
        cells = " | ".join(fmt.format(res.get(key, 0.0)) for key, _, fmt in METRIC_ROWS)
        lines.append(f"| {name} | {cells} |")
    lines.append("")

    base = next((v for k, v in ctrls.items() if k.startswith("static")), None)
    adapt = ctrls.get("granular adaptive")
    oracle = ctrls.get("oracle (upper bound)")
    if base and adapt:
        lines.append("## What this shows\n")
        dd = adapt["mean_dwell_turns"] - base["mean_dwell_turns"]
        di = adapt["mean_intelligence_yield"] - base["mean_intelligence_yield"]
        lines.append(f"- the adaptive controller changes dwell time by **{dd:+.2f} turns** "
                     f"and intelligence yield by **{di:+.2f} TTPs** versus the static honeypot")
        lines.append(f"- it abandons on {adapt['abandon_rate']:.1%} of sessions vs "
                     f"{base['abandon_rate']:.1%} for static")
        if oracle:
            reach = adapt["mean_dwell_turns"] / oracle["mean_dwell_turns"]
            lines.append(f"- the oracle ceiling is {oracle['mean_dwell_turns']:.2f} turns, so "
                         f"the adaptive controller reaches **{reach:.0%} of what a perfect "
                         f"response policy would achieve** — the remaining gap is the "
                         f"classification error, not the response policy")
        lines.append("")
        lines.append("Every controller runs the SAME classifier and differs ONLY in how the "
                     "action is chosen, so a dwell-time difference is attributable to the "
                     "**response policy** rather than to the classifier.\n")

    sens = data.get("sensitivity")
    if sens:
        lines.append("## Robustness — the ordering must not be an artefact of one parameter\n")
        lines.append("The repeat penalty is the term that could be accused of rigging the "
                     "comparison in the adaptive arm's favour, so the sweep includes "
                     "`repeat=0.0` (switched off entirely).\n")
        keys = sorted(sens)
        ctrl_names = list(next(iter(sens.values())).keys())
        lines.append("| setting | " + " | ".join(ctrl_names) + " | adaptive > static |")
        lines.append("|" + "---|" * (len(ctrl_names) + 2))
        for setting in keys:
            row = sens[setting]
            static_key = next(k for k in row if k.startswith("static"))
            ok = "yes" if row["granular adaptive"] > row[static_key] else "**NO**"
            cells = " | ".join(f"{row[c]:.2f}" for c in ctrl_names)
            lines.append(f"| {setting} | {cells} | {ok} |")
        lines.append("")

    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[4.4] wrote {REPORT}")


if __name__ == "__main__":
    raise SystemExit(main())
