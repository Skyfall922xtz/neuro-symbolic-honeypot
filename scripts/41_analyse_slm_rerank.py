"""Task 4.3 (analysis) — why does the SLM re-rank help or hurt?

The ablation reports WHAT the FULL arm scored. This reports WHY, by pairing every
observation against the cached model reply and asking the questions that decide whether an
SLM re-ranker is worth its cost:

  * how often does the model agree with the granular layer's top-1?
  * when it OVERRIDES, is it right more often than the layer it overrode?
  * where does the ground truth move — up or down?
  * is the model's confidence calibrated (higher confidence -> more often correct)?

Reads only committed artifacts (sessions + the SLM cache), so it re-runs instantly and
reproduces the recorded numbers without touching a model.

Usage:
    python scripts/41_analyse_slm_rerank.py --cache slm_cache_llama32_3b.json \
        --model-name llama3.2:latest --out task_4_3_slm_analysis.md
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR, REPORTS_DIR  # noqa: E402
from gnsr.eval.replay import load_sessions  # noqa: E402
from gnsr.granular.behavior_table import CONDITION_ATTRS, to_decision_row  # noqa: E402
from gnsr.reasoning.granular_engine import ReferenceIndex, classify  # noqa: E402

DATASET = PROCESSED_DIR / "behavior_dataset.csv"
SESSIONS = PROCESSED_DIR / "replay_sessions.json"
MAX_CANDIDATES = 8


def analyse(cache_path: Path, model_name: str, sessions) -> dict:
    cache = json.loads(cache_path.read_text(encoding="utf-8"))
    with DATASET.open(encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    train = [to_decision_row(r) for r in rows if r.get("split") == "train"]
    ref = ReferenceIndex.build(train, CONDITION_ATTRS, "technique_id")

    n = 0
    agree = gran_right = model_right = 0
    up = down = same = 0
    override_n = override_right = 0
    unparsed = 0
    conf_correct: list[float] = []
    conf_wrong: list[float] = []

    for s in sessions:
        for o in s.observations:
            v = classify(o.row, ref, None)
            g_order = [t for t, _ in v.ranked]
            cands = g_order[:MAX_CANDIDATES]
            if not cands:
                continue
            key = json.dumps([model_name, o.command, list(cands)], ensure_ascii=False)
            entry = cache.get(key)
            if entry is None:
                continue
            # cache entries are {"raw":..., "proposals":[...]} in the current format, or a
            # bare list in the legacy format
            stored = entry["proposals"] if isinstance(entry, dict) else entry
            # A reply the parser could not read comes back as every candidate at
            # confidence 0.0 with the "not ranked by model" rationale. If that happened the
            # arm is NOT measuring the model's judgement, so it must be counted and
            # reported rather than silently inflating the disagreement rate.
            if all(p["confidence"] == 0.0 for p in stored):
                unparsed += 1
            allowed = set(cands)
            props = sorted(stored, key=lambda p: (-p["confidence"], p["technique_id"]))
            m_order = [p["technique_id"] for p in props if p["technique_id"] in allowed]
            if not m_order:
                continue

            n += 1
            agree += m_order[0] == g_order[0]
            gran_right += g_order[0] == o.technique_id
            model_right += m_order[0] == o.technique_id

            conf = next(p["confidence"] for p in props if p["technique_id"] == m_order[0])
            (conf_correct if m_order[0] == o.technique_id else conf_wrong).append(float(conf))

            if m_order[0] != g_order[0]:
                override_n += 1
                override_right += m_order[0] == o.technique_id

            if o.technique_id in g_order and o.technique_id in m_order:
                gp, mp = g_order.index(o.technique_id), m_order.index(o.technique_id)
                if mp < gp:
                    up += 1
                elif mp > gp:
                    down += 1
                else:
                    same += 1

    def mean(xs: list[float]) -> float:
        return sum(xs) / len(xs) if xs else 0.0

    return {
        "model": model_name, "paired_observations": n,
        "unparsed_replies": unparsed,
        "unparsed_rate": unparsed / n if n else 0.0,
        "agreement_with_granular_top1": agree / n if n else 0.0,
        "granular_top1_accuracy": gran_right / n if n else 0.0,
        "model_top1_accuracy": model_right / n if n else 0.0,
        "overrides": override_n,
        "override_accuracy": override_right / override_n if override_n else 0.0,
        "truth_moved_up": up, "truth_moved_down": down, "truth_unmoved": same,
        "net_movement": up - down,
        "mean_confidence_when_correct": mean(conf_correct),
        "mean_confidence_when_wrong": mean(conf_wrong),
        "n_correct": len(conf_correct), "n_wrong": len(conf_wrong),
    }


def to_markdown(a: dict) -> str:
    n = a["paired_observations"]
    lines = [
        f"# SLM re-rank analysis — `{a['model']}`\n",
        f"Paired observations: **{n}**. Every observation is matched against its cached model "
        "reply, so these numbers reproduce without re-running the model.\n",
        "## Headline\n",
        "| question | answer |",
        "|---|---|",
        f"| does the model agree with the granular top-1? | **{a['agreement_with_granular_top1']:.1%}** |",
        f"| granular layer top-1 accuracy | {a['granular_top1_accuracy']:.1%} |",
        f"| model top-1 accuracy | {a['model_top1_accuracy']:.1%} |",
        f"| how often the model overrides the granular top-1 | {a['overrides']} / {n} "
        f"({a['overrides'] / n:.1%}) |",
        f"| **when it overrides, how often is it right?** | **{a['override_accuracy']:.1%}** |",
        f"| ground truth moved UP / DOWN / unchanged | {a['truth_moved_up']} / "
        f"{a['truth_moved_down']} / {a['truth_unmoved']} |",
        f"| net movement of the ground truth | **{a['net_movement']:+d}** |",
        f"| replies the JSON parser could not read | {a['unparsed_replies']} "
        f"({a['unparsed_rate']:.1%}) |",
        "",
        "## Confidence calibration\n",
        "| | mean confidence | n |",
        "|---|---|---|",
        f"| model's top-1 was CORRECT | {a['mean_confidence_when_correct']:.3f} | {a['n_correct']} |",
        f"| model's top-1 was WRONG | {a['mean_confidence_when_wrong']:.3f} | {a['n_wrong']} |",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cache", required=True, help="cache filename under data/processed/")
    ap.add_argument("--model-name", required=True, help="the name recorded in the cache key")
    ap.add_argument("--out", default="task_4_3_slm_analysis.md")
    args = ap.parse_args()

    cache_path = PROCESSED_DIR / args.cache
    if not cache_path.exists():
        raise SystemExit(f"cache not found: {cache_path}")
    sessions = load_sessions(SESSIONS)
    a = analyse(cache_path, args.model_name, sessions)

    out = REPORTS_DIR / args.out
    out.write_text(to_markdown(a), encoding="utf-8")
    (PROCESSED_DIR / (args.cache.replace("slm_cache_", "slm_analysis_").replace(".json", ".json"))
     ).write_text(json.dumps(a, indent=1, sort_keys=True) + "\n", encoding="utf-8")

    for k, v in a.items():
        print(f"  {k}: {v}")
    print(f"[4.3] wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
