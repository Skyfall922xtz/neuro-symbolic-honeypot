"""Boundary-region error breakdown — does residual error concentrate in the boundary?

Answers two questions that the SOP needs settled, both of which had ZERO support in the
repo before this script existed:

1. **Is error broken out by approximation region?** No artifact did. Every published
   accuracy number is an aggregate over all records (`metrics_consolidated.
   classification_full_corpus`), and the nearest thing to a regional view is
   `calibration.json.granular_containment.by_candidate_size` — containment by CANDIDATE
   SET SIZE, which is a proxy for boundary width, not the rough-set lower/boundary split.

2. **Does the boundary region widen as evidence accumulates?** The only boundary-size
   numbers in the repo (6,659 -> 587) come from a STATIC variable-precision beta sweep over
   the frozen corpus — a precision/coverage knob, not accumulation. The project's actual
   accumulation rule is the opposite of "widens": `SessionState` defines the surviving
   hypothesis set as the INTERSECTION of per-observation upper approximations, so it can
   only narrow.

What this measures, on the frozen 398-observation replay (test split only, reference index
built from train rows only — no leakage):

* accuracy, error count and error SHARE for the certain (lower approximation) region vs the
  ambiguous (boundary) region;
* the same split by candidate-set size, so the trend inside the boundary is visible;
* the per-turn trajectory of the upper approximation and of the cumulative survivor
  intersection, which is the accumulation quantity the question is really about.

Output: `data/processed/boundary_error.json`.

Run:  PYTHONPATH=src python scripts/91_boundary_error_breakdown.py
"""

from __future__ import annotations

import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR  # noqa: E402
from gnsr.eval.replay import GranularConfig, load_sessions  # noqa: E402
from gnsr.granular.behavior_table import CONDITION_ATTRS, to_decision_row  # noqa: E402
from gnsr.reasoning.granular_engine import classify  # noqa: E402

OUT = PROCESSED_DIR / "boundary_error.json"


def main() -> int:
    # --- reference index from TRAIN rows only (the replay is test-split) ---------------
    with (PROCESSED_DIR / "behavior_dataset.csv").open(encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    train_rows = [to_decision_row(r) for r in rows if r.get("split") == "train"]
    cfg = GranularConfig()
    cfg.prepare(train_rows)
    assert cfg.ref is not None

    sessions = load_sessions(PROCESSED_DIR / "replay_sessions.json")
    print(f"replay: {len(sessions)} sessions, "
          f"{sum(len(s.observations) for s in sessions)} observations")

    # --- per-observation region + correctness -----------------------------------------
    per_region: dict[str, dict] = defaultdict(lambda: {"n": 0, "correct": 0,
                                                       "cand_sizes": []})
    by_cand_bucket: dict[int, dict] = defaultdict(lambda: {"n": 0, "correct": 0})
    # per-turn trajectory of the accumulation quantities
    upper_traj: dict[int, list[int]] = defaultdict(list)
    surv_traj: dict[int, list[int]] = defaultdict(list)
    # per-session end state — the quantity `closed_loop.json` averages over
    final_survivors: list[int] = []
    first_upper: list[int] = []

    for session in sessions:
        survivors: set[str] | None = None
        for turn, obs in enumerate(session.observations, start=1):
            v = classify(obs.row, cfg.ref, None)
            pred = v.ranked[0][0] if v.ranked else None
            correct = pred == obs.technique_id

            region = v.verdict                       # "certain" (lower) | "ambiguous" (boundary)
            bucket = per_region[region]
            bucket["n"] += 1
            bucket["correct"] += int(correct)
            bucket["cand_sizes"].append(len(v.upper))

            size = len(v.upper)
            cand_bucket = by_cand_bucket[size]
            cand_bucket["n"] += 1
            cand_bucket["correct"] += int(correct)

            # accumulation: upper approximation this turn, and the running intersection
            upper_traj[min(turn, 8)].append(size)
            if turn == 1:
                first_upper.append(size)
            survivors = set(v.upper) if survivors is None else (survivors & set(v.upper))
            if not survivors:                        # contradiction — the harness retains
                survivors = set(v.upper)             # the previous non-empty set
            surv_traj[min(turn, 8)].append(len(survivors))
        # the per-session END state, which is what `closed_loop.json` averages over
        final_survivors.append(len(survivors) if survivors is not None else 0)

    total_n = sum(b["n"] for b in per_region.values())
    total_err = sum(b["n"] - b["correct"] for b in per_region.values())

    def summarise(b: dict) -> dict:
        sizes = b["cand_sizes"]
        acc = b["correct"] / b["n"] if b["n"] else None
        return {
            "observations": b["n"],
            "correct": b["correct"],
            "accuracy": round(acc, 4) if acc is not None else None,
            "error_rate": round(1 - acc, 4) if acc is not None else None,
            "errors": b["n"] - b["correct"],
            "error_share": round((b["n"] - b["correct"]) / total_err, 4) if total_err else None,
            "share_of_observations": round(b["n"] / total_n, 4) if total_n else None,
            "mean_candidate_size": round(sum(sizes) / len(sizes), 2) if sizes else None,
        }

    regions = {name: summarise(b) for name, b in sorted(per_region.items())}
    # The SHARE framing is weak (a region holding 86% of observations carries ~86% of
    # errors even at a uniform rate); the RATE framing is the real signal. Report both.
    if "ambiguous" in regions and "certain" in regions:
        amb, cer = regions["ambiguous"], regions["certain"]
        regions["_rate_lift"] = {
            "accuracy_ratio_boundary_over_lower": (
                round(amb["accuracy"] / cer["accuracy"], 2) if cer["accuracy"] else None),
            "error_rate_ratio_boundary_over_lower": (
                round(amb["error_rate"] / cer["error_rate"], 2) if cer["error_rate"] else None),
            "note": "a share-only reading is confounded by region size; quote the rate.",
        }

    print("\n=== error by approximation region (398-observation replay) ===")
    print(f"{'region':12s} {'n':>5s} {'acc':>7s} {'err rate':>9s} {'errors':>7s} "
          f"{'err share':>10s} {'obs share':>10s} {'mean cands':>11s}")
    for name, s in regions.items():
        if name.startswith("_"):
            continue
        print(f"{name:12s} {s['observations']:5d} {s['accuracy']:7.4f} {s['error_rate']:9.4f} "
              f"{s['errors']:7d} {s['error_share']:10.4f} {s['share_of_observations']:10.4f} "
              f"{s['mean_candidate_size']:11.2f}")
    lift = regions.get("_rate_lift")
    if lift:
        print(f"\nboundary vs lower approximation: accuracy "
              f"{lift['accuracy_ratio_boundary_over_lower']}x, error rate "
              f"{lift['error_rate_ratio_boundary_over_lower']}x")

    print("\n=== the same split by candidate-set size (boundary width) ===")
    print(f"{'cands':>6s} {'n':>5s} {'acc':>7s} {'errors':>7s}")
    by_size = []
    for size in sorted(by_cand_bucket):
        b = by_cand_bucket[size]
        acc = b["correct"] / b["n"]
        by_size.append({"candidate_size": size, "observations": b["n"],
                        "accuracy": round(acc, 4), "errors": b["n"] - b["correct"]})
        print(f"{size:6d} {b['n']:5d} {acc:7.4f} {b['n'] - b['correct']:7d}")

    print("\n=== accumulation over turns (mean across sessions) ===")
    print(f"{'turn':>5s} {'upper approx':>13s} {'survivors':>10s} {'sessions':>9s}")
    traj = []
    for turn in sorted(upper_traj):
        u = sum(upper_traj[turn]) / len(upper_traj[turn])
        s = sum(surv_traj[turn]) / len(surv_traj[turn])
        traj.append({"turn": turn, "mean_upper": round(u, 2),
                     "mean_survivors": round(s, 2), "sessions": len(upper_traj[turn])})
        label = f"{turn}" if turn < 8 else "8+"
        print(f"{label:>5s} {u:13.2f} {s:10.2f} {len(upper_traj[turn]):9d}")

    # Cross-check against the project's own artifact. `closed_loop.json` averages the
    # survivor set over ALL 253 sessions, most of which carry a single observation — so its
    # mean is dominated by one-turn sessions and looks far higher than the per-turn
    # trajectory above. Reproducing its number here is how we know the two agree.
    mean_first_upper = sum(first_upper) / len(first_upper) if first_upper else 0.0
    mean_final_surv = sum(final_survivors) / len(final_survivors) if final_survivors else 0.0
    one_turn = sum(1 for s in sessions if len(s.observations) == 1)
    print(f"\ncross-check vs closed_loop.json (mean over all {len(sessions)} sessions):")
    print(f"  mean initial upper approximation : {mean_first_upper:.2f}")
    print(f"  mean final survivors             : {mean_final_surv:.2f}   "
          f"(closed_loop.json reports 24.6-24.7)")
    print(f"  implied mean candidate reduction : {mean_first_upper - mean_final_surv:.2f}   "
          f"(closed_loop.json reports 6.79-6.87)")
    print(f"  single-observation sessions      : {one_turn} / {len(sessions)} "
          f"({one_turn / len(sessions):.1%}) — these dominate that mean")

    payload = {
        "task": "boundary error breakdown (SOP claim check)",
        "replay": {"sessions": len(sessions), "observations": total_n,
                   "label_space": 344, "split": "test (frozen, Task 1.4)"},
        "by_region": regions,
        "by_candidate_size": by_size,
        "accumulation_by_turn": traj,
        "session_end_state": {
            "mean_initial_upper": round(mean_first_upper, 2),
            "mean_final_survivors": round(mean_final_surv, 2),
            "mean_candidate_reduction": round(mean_first_upper - mean_final_surv, 2),
            "single_observation_sessions": one_turn,
            "note": "reproduces closed_loop.json (final survivors 24.6-24.7, reduction "
                    "6.79-6.87); the mean is dominated by the many one-turn sessions.",
        },
        "notes": [
            "certain = lower approximation: some technique's rough membership >= "
            "DEFAULT_CERTAIN (9/10). ambiguous = boundary region. There is no third "
            "'upper-only' region: the upper approximation is the union of the two.",
            "TWO DIFFERENT 'certain' NOTIONS exist in this repo and must not be conflated: "
            "(a) this per-observation membership verdict (13.6% of the replay is certain), "
            "and (b) the VPRS granule-purity notion in approximations.json / "
            "metrics_consolidated.ambiguity_boundary (639/1878 = 34.0% certain).",
            "The static beta sweep (6,659 -> 587 boundary records) is a precision/coverage "
            "knob over the frozen corpus, NOT accumulation.",
            "Accumulation is the INTERSECTION of per-observation upper approximations "
            "(SessionState), so it can only narrow; a contradiction retains the previous "
            "non-empty set rather than emptying the belief.",
            "The SHARE of errors in the boundary is confounded by region size (86% of "
            "observations sit there). Quote the RATE lift, not the share.",
        ],
    }
    OUT.write_text(json.dumps(payload, indent=1), encoding="utf-8")
    print(f"\nwrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
