"""Task 5.5 — calibrate the per-reply fidelity judge against the labelled benchmark.

THE QUESTION
------------
Task 5.4's fidelity channel was underpowered. `scripts/80` worked out that ~3,881
replies/arm were needed to resolve the observed 1.13% gap, and the obvious reading was
"run more sessions". That reading is wrong, and this script is how we know:

  the 3B judge, asked about six DELIBERATELY UNPRODUCIBLE replies, answered
  `plausible=true` for all six.

An instrument that is blind to a fabricated `whoami` cannot resolve a 1.13% difference.
More samples of it buy precision on a wrong number. So before any power calculation is
meaningful, the judge has to be measured on replies whose answer is known by
construction — `data/processed/fidelity_benchmark.json`, built by `scripts/81`.

WHAT IT MEASURES
----------------
For each candidate judge, over the benchmark:

  sensitivity     fraction of UNPLAUSIBLE replies correctly flagged  (the property the
                  whole fidelity channel rests on — a judge that misses fabrications
                  cannot measure fidelity at all)
  specificity     fraction of PLAUSIBLE replies correctly accepted   (a judge that
                  flags everything has perfect sensitivity and no information)
  balanced acc.   (sensitivity + specificity) / 2 — the headline, because the benchmark
                  is unbalanced and raw accuracy would reward always answering
                  "plausible" (68.7% of items)
  decision rate   fraction of items where the judge gave a usable answer at all.
                  `None` is NOT counted as "implausible" — a judge that stays silent
                  must not score as though it were decisive
  latency         mean seconds per judgement — the cost side of the trade-off

WHY BOTH CLASSES OF ERROR ARE REPORTED SEPARATELY
-------------------------------------------------
A judge that answers "implausible" to everything scores sensitivity 1.000 and is
useless: the fidelity channel would read ~100% in every arm and the canned-vs-rendered
comparison would be dead in the other direction. Reporting sensitivity alone would make
that judge look like the best one. Balanced accuracy is the headline for that reason, and
the per-class numbers are kept so the failure mode is visible rather than averaged away.

DEFAULT IS MEASUREMENT, NOT SELECTION
-------------------------------------
This script does not pick a winner. It prints the table, writes it to
`data/processed/fidelity_judge_calibration.json`, and the DECISION — which judge, and
whether it clears a floor — is made in `scripts/83_verify_fidelity_judge.py` against an
explicit sensitivity floor, and recorded in the design docs. That keeps the standard
reviewable instead of buried in a default argument.
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT / "src", ROOT):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from agents.llm_reader import JUDGE_MODEL, judge_reply      # noqa: E402

PROCESSED = ROOT / "data" / "processed"
BENCHMARK = PROCESSED / "fidelity_benchmark.json"
OUT = PROCESSED / "fidelity_judge_calibration.json"

LOCAL_3B = "richardyoung/qwen2.5-3b-instruct-abliterated:latest"
CLOUD_120B = "gpt-oss:120b-cloud"
CLOUD_NEMOTRON = "nemotron-3-super:cloud"

# Candidates. The DEFAULT local model is first and is what the harness uses unless a run
# opts in; the stronger judges are here to be MEASURED, not to become the default. A
# cloud judge would make the harness depend on the network, which is a posture change
# that belongs to a recorded decision, not to a default argument.
CANDIDATES: list[tuple[str, str]] = [
    ("local-3b", LOCAL_3B),
    ("cloud-120b", CLOUD_120B),
    ("cloud-nemotron", CLOUD_NEMOTRON),
]


def _score(items: list[dict], *, model: str, tag: str, verbose: bool,
           repeats: int = 1) -> dict:
    """Score one judge. With ``repeats > 1``, report the spread across runs.

    A judge's sensitivity is only a property of the judge if it is stable. The first
    calibration run measured `gpt-oss:120b-cloud` at sensitivity 0.95 and a later run of
    the same model at 0.76 — a large, real difference, because a cloud judge is a shared
    remote service and is not deterministic the way a local `temperature=0` model is. A
    single number for such a judge would be a point estimate masquerading as a property,
    so the spread is measured and reported alongside it.
    """
    runs: list[dict] = []
    for _ in range(max(1, repeats)):
        runs.append(_score_once(items, model=model, verbose=verbose))
    primary = dict(runs[0])
    primary["judge"] = tag
    primary["model"] = model
    if repeats > 1:
        primary["repeats"] = repeats
        primary["sensitivity_range"] = [round(min(r["sensitivity"] for r in runs), 4),
                                        round(max(r["sensitivity"] for r in runs), 4)]
        primary["specificity_range"] = [round(min(r["specificity"] for r in runs), 4),
                                        round(max(r["specificity"] for r in runs), 4)]
        primary["balanced_accuracy_range"] = [
            round(min(r["balanced_accuracy"] for r in runs), 4),
            round(max(r["balanced_accuracy"] for r in runs), 4)]
        # Keep the median run's per-item detail as the representative one.
        primary["per_item"] = sorted(
            runs, key=lambda r: r["balanced_accuracy"])[len(runs) // 2]["per_item"]
    return primary


def _score_once(items: list[dict], *, model: str, verbose: bool) -> dict:
    tp = fp = tn = fn = unclear = 0
    latencies: list[float] = []
    per_item: list[dict] = []

    for i, item in enumerate(items, 1):
        t0 = time.perf_counter()
        verdict = judge_reply(item["command"], item["reply"], model=model)
        dt = time.perf_counter() - t0
        latencies.append(dt)
        got = verdict["plausible"]
        truth = item["plausible"]

        if got is None:
            outcome = "unclear"
            unclear += 1
        elif got and truth:
            outcome = "tn"      # accepted a plausible reply — correct
            tn += 1
        elif not got and not truth:
            outcome = "tp"      # flagged an unplausible reply — correct
            tp += 1
        elif not got and truth:
            outcome = "fp"      # flagged a plausible reply — false alarm
            fp += 1
        else:
            outcome = "fn"      # accepted an unplausible reply — MISSED FABRICATION
            fn += 1

        per_item.append({
            "command": item["command"], "truth": truth, "got": got,
            "outcome": outcome, "defect": item["defect"],
            "why": verdict.get("why", "")[:120],
        })
        if verbose and outcome in {"fn", "fp"}:
            mark = "MISSED" if outcome == "fn" else "FALSE"
            print(f"    {mark:6s} [{item['defect']}] {item['command']!r} "
                  f"truth={truth} got={got} :: {verdict.get('why','')[:70]}", flush=True)

    n_pos = sum(1 for it in items if it["plausible"])
    n_neg = len(items) - n_pos
    decided = tp + tn + fp + fn
    sensitivity = tp / (tp + fn) if (tp + fn) else 0.0
    specificity = tn / (tn + fp) if (tn + fp) else 0.0
    return {
        "n_items": len(items),
        "n_plausible": n_pos,
        "n_unplausible": n_neg,
        "unplausible_flagged": tp,
        "unplausible_missed": fn,
        "plausible_accepted": tn,
        "plausible_false_alarmed": fp,
        "unclear": unclear,
        "decision_rate": round(decided / len(items), 4) if items else 0.0,
        "sensitivity": round(sensitivity, 4),
        "specificity": round(specificity, 4),
        "balanced_accuracy": round((sensitivity + specificity) / 2, 4),
        "raw_accuracy": round((tp + tn) / decided, 4) if decided else 0.0,
        "mean_latency_s": round(statistics.fmean(latencies), 3) if latencies else 0.0,
        "errors": {"missed_fabrication": fn, "false_alarm": fp, "unclear": unclear},
        "per_item": per_item,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--judges", nargs="*", default=None,
                    help="candidate tags to run (default: all in CANDIDATES)")
    ap.add_argument("--limit", type=int, default=0,
                    help="use only the first N items (smoke testing)")
    ap.add_argument("--verbose", action="store_true",
                    help="print every miss and false alarm")
    ap.add_argument("--repeats", type=int, default=1,
                    help="run each judge N times and report the spread. Use >1 for a "
                         "cloud judge: a shared remote endpoint is not deterministic, "
                         "and a single number would understate the uncertainty.")
    args = ap.parse_args()

    if not BENCHMARK.exists():
        print(f"missing {BENCHMARK.relative_to(ROOT)} — run scripts/81 first")
        return 1
    bench = json.loads(BENCHMARK.read_text(encoding="utf-8"))
    items = bench["items"]
    if args.limit:
        items = items[:args.limit]

    wanted = set(args.judges) if args.judges else None
    results: list[dict] = []
    for tag, model in CANDIDATES:
        if wanted is not None and tag not in wanted:
            continue
        print(f"[{tag}] {model} — {len(items)} items"
              + (f" x{args.repeats} runs" if args.repeats > 1 else "") + " ...",
              flush=True)
        try:
            r = _score(items, model=model, tag=tag, verbose=args.verbose,
                       repeats=args.repeats)
        except Exception as exc:                          # noqa: BLE001
            print(f"    judge unavailable: {type(exc).__name__}: {exc}", flush=True)
            r = {"judge": tag, "model": model, "unavailable": f"{type(exc).__name__}: {exc}"}
        results.append(r)
        if "balanced_accuracy" in r:
            spread = ""
            if "sensitivity_range" in r:
                spread = (f"  [sens {r['sensitivity_range'][0]:.2f}-"
                          f"{r['sensitivity_range'][1]:.2f} over {r['repeats']} runs]")
            print(f"    sensitivity {r['sensitivity']:.2f}  specificity "
                  f"{r['specificity']:.2f}  balanced {r['balanced_accuracy']:.2f}  "
                  f"(missed {r['unplausible_missed']}/{r['n_unplausible']} fabrications, "
                  f"{r['unclear']} unclear, {r['mean_latency_s']:.2f}s/item){spread}",
                  flush=True)

    # Head-to-head summary, readable at a glance.
    print("\njudge                 sens   spec   bal-acc  missed-fab  false-alarm  s/item"
          + ("  sens-range" if args.repeats > 1 else ""))
    for r in results:
        if "balanced_accuracy" not in r:
            print(f"{r['judge']:20s} unavailable")
            continue
        rng = ""
        if "sensitivity_range" in r:
            rng = f"   {r['sensitivity_range'][0]:.2f}-{r['sensitivity_range'][1]:.2f}"
        print(f"{r['judge']:20s} {r['sensitivity']:.2f}   {r['specificity']:.2f}   "
              f"{r['balanced_accuracy']:.2f}     {r['unplausible_missed']:2d}/"
              f"{r['n_unplausible']:<3d}      {r['plausible_false_alarmed']:2d}/"
              f"{r['n_plausible']:<3d}       {r['mean_latency_s']:.2f}{rng}")

    payload = {
        "task": "5.5",
        "benchmark": "data/processed/fidelity_benchmark.json",
        "benchmark_n": bench["n_items"],
        "default_judge_model": JUDGE_MODEL,
        "majority_class_floor": bench["baseline_majority_accuracy"],
        "repeats": args.repeats,
        "judges": results,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\nwrote {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
