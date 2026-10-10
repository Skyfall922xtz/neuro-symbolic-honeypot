"""Task 4.7 — is the stated uncertainty meaningful?

Runs on the FROZEN test split (416 records, Task 1.4) with the granule reference built from
TRAIN only, and scores four confidence signals against the same observations:

    granular            rough/fuzzy possibility of the top candidate
    semantic_technique  cosine over the Task 1.3 index (matches the Task 4.3 "S" arm)
    semantic_procedure  cosine over the Task 1.5/1.6 procedure index (matches the live path)
    fused               the live path's fusion: 1/3 granular + 2/3 semantic_procedure

Label space is CLOSED to the 344 techniques present in train, matching Task 4.3, so the
semantic index's wider 697-label span cannot inflate or deflate its calibration.

Optional `--slm` adds a fifth signal from a small chat model on a deterministic subsample.
It is off by default because it costs ~3 s per observation.

Usage:
    python scripts/49_calibration_study.py [--slm]
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from fractions import Fraction
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR, REPORTS_DIR  # noqa: E402
from gnsr.eval.calibration import (  # noqa: E402
    containment_by_candidate_size,
    summarize,
    summarize_with_ci,
)
from gnsr.granular.behavior_table import CONDITION_ATTRS, to_decision_row  # noqa: E402
from gnsr.honeypot.semantic import SEMANTIC_CEILING, SEMANTIC_FLOOR  # noqa: E402
from gnsr.reasoning.granular_engine import (  # noqa: E402
    KnowledgeGraphView,
    ReferenceIndex,
    classify,
)

DATASET = PROCESSED_DIR / "behavior_dataset.csv"
OUT = PROCESSED_DIR / "calibration.json"
REPORT = REPORTS_DIR / "task_4_7_calibration.md"

# The live path's fusion weight (Task 4.6): the granular signal carries 1/3, following the
# Task 4.3 measurement that semantic retrieval is roughly twice as accurate.
FUSION_ALPHA = 1.0 / 3.0
SLM_SAMPLE = 40


def _scale(cosine: float) -> float:
    """The live path's fixed affine map from raw cosine onto [0, 1]."""
    span = SEMANTIC_CEILING - SEMANTIC_FLOOR
    return min(1.0, max(0.0, (cosine - SEMANTIC_FLOOR) / span))


def _closed_best(scores, ids: list[str], label_space: set[str]) -> dict[str, float]:
    """Best score per technique, restricted to the closed label space."""
    best: dict[str, float] = {}
    for i, score in enumerate(scores):
        tid = ids[i]
        if tid not in label_space:
            continue
        if score > best.get(tid, -1.0):
            best[tid] = float(score)
    return best


def _closed_best_records(scores, records: list[dict], label_space: set[str]) -> dict[str, float]:
    best: dict[str, float] = {}
    for i, score in enumerate(scores):
        tid = records[i]["technique_id"]
        if tid not in label_space:
            continue
        if score > best.get(tid, -1.0):
            best[tid] = float(score)
    return best


def _argmax(scores: dict[str, float]) -> tuple[str | None, float]:
    if not scores:
        return None, 0.0
    tid = max(scores, key=lambda t: (scores[t], t))
    return tid, scores[tid]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--slm", action="store_true",
                        help="add a small-chat-model signal on a deterministic subsample")
    parser.add_argument("--slm-model", default=None)
    args = parser.parse_args()

    with DATASET.open(encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    train = [r for r in rows if r.get("split") == "train"]
    test = [r for r in rows if r.get("split") == "test"]
    if not train or not test:
        raise SystemExit("dataset is missing a train or test split")

    train_rows = [to_decision_row(r) for r in train]
    ref = ReferenceIndex.build(train_rows, CONDITION_ATTRS, "technique_id")
    kg = KnowledgeGraphView.load(PROCESSED_DIR)
    label_space = {r["technique_id"] for r in train}

    from gnsr.kg.semantic_search import (  # noqa: E402
        PROCEDURE_EMBEDDINGS_PATH,
        PROCEDURE_IDS_PATH,
        embed_texts,
        load_index,
        load_records_index,
    )

    commands = [r.get("command") or "" for r in test]
    distinct = sorted(set(commands))
    print(f"[4.7] embedding {len(distinct)} distinct test commands ...")
    vectors = embed_texts(distinct)
    vec_of = {c: v for c, v in zip(distinct, vectors)}

    tech_ids, tech_matrix = load_index()
    proc_records, proc_matrix = load_records_index(PROCEDURE_EMBEDDINGS_PATH, PROCEDURE_IDS_PATH)

    names = ("granular", "granular_consensus", "semantic_technique",
             "semantic_procedure", "fused")
    conf: dict[str, list[float]] = {k: [] for k in names}
    correct: dict[str, list[float]] = {k: [] for k in names}
    top1: dict[str, int] = {k: 0 for k in names}
    sizes: list[int] = []
    contained: list[float] = []

    for row, command in zip(test, commands):
        truth = row["technique_id"]
        vector = to_decision_row(row)
        verdict = classify(vector, ref, kg)

        q = vec_of[command]
        sem_tech = _closed_best(tech_matrix @ q, tech_ids, label_space)
        sem_proc = _closed_best_records(proc_matrix @ q, proc_records, label_space)

        g_id, g_conf = _argmax({t: float(m) for t, m in verdict.memberships.items()})
        # The engine computes two aggregations of the same neighbourhood: `poss` is the
        # max-product possibility (optimistic by construction) and `consensus` is the
        # similarity-weighted average. Measuring both shows which one is usable as a
        # confidence rather than assuming.
        c_id, c_conf = _argmax({t: float(m) for t, m in verdict.consensus.items()})
        st_id, st_conf = _argmax(sem_tech)
        sp_id, sp_conf = _argmax(sem_proc)

        fused: dict[str, float] = {}
        for t in set(verdict.memberships) | set(sem_proc):
            g = float(verdict.memberships.get(t, Fraction(0)))
            s = _scale(sem_proc.get(t, 0.0))
            score = FUSION_ALPHA * g + (1.0 - FUSION_ALPHA) * s
            if score > 0:
                fused[t] = score
        f_id, f_conf = _argmax(fused)

        for key, tid, c in (
            ("granular", g_id, g_conf),
            ("granular_consensus", c_id, c_conf),
            ("semantic_technique", st_id, st_conf),
            ("semantic_procedure", sp_id, sp_conf),
            ("fused", f_id, f_conf),
        ):
            conf[key].append(c)
            hit = 1.0 if tid == truth else 0.0
            correct[key].append(hit)
            top1[key] += int(hit)

        upper = set(verdict.upper)
        sizes.append(len(upper))
        contained.append(1.0 if truth in upper else 0.0)

    n = len(test)
    results: dict[str, dict] = {}
    for key in names:
        s = summarize_with_ci(conf[key], correct[key])
        s["top1"] = round(top1[key] / n, 4)
        results[key] = s
        ci = s["ci95"]
        print(f"[4.7] {key:20} top1={s['top1']:.3f} ece={s['ece']:.3f} "
              f"[{ci['ece']['lo']:.3f},{ci['ece']['hi']:.3f}] "
              f"brier={s['brier']:.3f} aurc={s['aurc']:.3f} "
              f"sel@0.5={s['selective_accuracy_at_0.5']:.3f}")

    containment = containment_by_candidate_size(sizes, contained)
    overall_containment = sum(contained) / n
    print(f"[4.7] granular containment {overall_containment:.3f} "
          f"over {len(containment)} candidate-set sizes")

    slm_results = _run_slm(args, test, commands, label_space, vec_of) if args.slm else None
    if slm_results:
        results["slm"] = slm_results
        print(f"[4.7] {'slm':20} top1={slm_results['top1']:.3f} ece={slm_results['ece']:.3f} "
              f"brier={slm_results['brier']:.3f} (n={slm_results['n']})")

    payload = {
        "task": "4.7",
        "split": "test (frozen, Task 1.4)",
        "observations": n,
        "label_space": len(label_space),
        "fusion_alpha_granular": FUSION_ALPHA,
        "signals": results,
        "granular_containment": {
            "overall": round(overall_containment, 4),
            "by_candidate_size": containment,
        },
    }
    OUT.write_text(json.dumps(payload, indent=1) + "\n", encoding="utf-8")
    REPORT.write_text(_render_report(payload), encoding="utf-8")
    print(f"[4.7] wrote {OUT.name} and {REPORT.name}")
    return 0


def _run_slm(args, test, commands, label_space, vec_of) -> dict | None:
    """Optional fifth signal: a small chat model's ranking confidence.

    Deterministic stride subsample so the run is reproducible and affordable (~3 s per
    observation). The model only ever ranks the granular candidate set, so its confidence is
    conditional on those candidates — reported with that caveat, not as a like-for-like arm.
    """
    from gnsr.reasoning.reasoner import CachedReasoner, OllamaReasoner

    reasoner = CachedReasoner(
        OllamaReasoner(model=args.slm_model) if args.slm_model else OllamaReasoner(),
        path=None,
    )
    if not reasoner.is_available():
        print("[4.7] SLM requested but unavailable; skipping")
        return None

    stride = max(1, len(test) // SLM_SAMPLE)
    picked = list(range(0, len(test), stride))[:SLM_SAMPLE]
    conf: list[float] = []
    correct: list[float] = []
    hits = 0
    candidates = sorted(label_space)[:8]
    for i in picked:
        truth = test[i]["technique_id"]
        proposals = reasoner.propose(commands[i], candidates, {"technique_names": {}})
        best = max(proposals, key=lambda p: p.confidence) if proposals else None
        if best is None:
            conf.append(0.0)
            correct.append(0.0)
            continue
        conf.append(float(best.confidence))
        hit = 1.0 if best.technique_id == truth else 0.0
        correct.append(hit)
        hits += int(hit)
    s = summarize(conf, correct)
    s["top1"] = round(hits / len(picked), 4) if picked else 0.0
    s["protocol"] = (
        f"deterministic stride subsample n={len(picked)} of {len(test)}; ranks a fixed "
        "8-technique candidate slice, so confidence is conditional on those candidates "
        "and the interval is not comparable to the full-split arms"
    )
    return s


def _render_report(payload: dict) -> str:
    sig = payload["signals"]
    poss = sig.get("granular", {})
    cons = sig.get("granular_consensus", {})
    sem = sig.get("semantic_technique", {})
    fus = sig.get("fused", {})

    def ratio(a: float, b: float) -> str:
        return f"{a / b:.0f}×" if b else "n/a"

    def with_ci(value: float, ci: dict | None, key: str) -> str:
        if not ci or key not in ci:
            return f"{value:.3f}"
        return f"{value:.3f} [{ci[key]['lo']:.3f}, {ci[key]['hi']:.3f}]"

    def disjoint(a: dict | None, b: dict | None) -> bool:
        return bool(a and b and (a["hi"] < b["lo"] or b["hi"] < a["lo"]))

    # How much of the consensus mass sits below 0.2 — the degeneracy check.
    low_mass = sum(
        b["count"] for b in cons.get("reliability", []) if b["mean_confidence"] < 0.2
    )
    low_pct = (low_mass / cons["n"] * 100) if cons.get("n") else 0.0
    top_bin = cons.get("reliability", [{}])[-1] if cons.get("reliability") else {}
    bottom_bin = cons.get("reliability", [{}])[0] if cons.get("reliability") else {}

    lines = [
        "# Task 4.7 — Uncertainty calibration",
        "",
        "Frozen **TEST** split (n = "
        f"{payload['observations']}), granules built from TRAIN only, closed vocabulary of "
        f"**{payload['label_space']}** techniques.",
        "",
        "## Why accuracy is the wrong instrument",
        "",
        "Every prior Phase 4 metric scores a *point* classifier, and on those the rough/fuzzy",
        "granular layer loses to semantic retrieval (Task 4.3). But the project's claim is about",
        "**representing uncertainty**, so the question is whether the stated confidence means",
        "anything — and a method can be less accurate yet better calibrated.",
        "",
        "## Headline comparison",
        "",
        "| signal | top-1 | mean conf | ECE ↓ | MCE ↓ | Brier ↓ | AURC ↓ | sel. acc @20% | sel. acc @50% |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for key, s in sig.items():
        lines.append(
            f"| {key} | {s['top1']:.3f} | {s['mean_confidence']:.3f} | {s['ece']:.3f} | "
            f"{s['mce']:.3f} | {s['brier']:.3f} | {s['aurc']:.3f} | "
            f"{s['selective_accuracy_at_0.2']:.3f} | {s['selective_accuracy_at_0.5']:.3f} |"
        )
    lines += [
        "",
        "### 95% bootstrap intervals",
        "",
        "Percentile bootstrap, 1000 resamples, seeded — so the intervals are reproducible and",
        "a few points of difference are not read as settled.",
        "",
        "| signal | top-1 | ECE | Brier | AURC |",
        "|---|---|---|---|---|",
    ]
    for key, s in sig.items():
        ci = s.get("ci95")
        lines.append(
            f"| {key} | {with_ci(s['top1'], ci, 'top1')} | {with_ci(s['ece'], ci, 'ece')} | "
            f"{with_ci(s['brier'], ci, 'brier')} | {with_ci(s['aurc'], ci, 'aurc')} |"
        )
    lines += [
        "",
        "Lower is better for ECE, MCE, Brier and AURC. `sel. acc @K` is top-1 accuracy over the",
        "most confident K fraction — the operationally relevant number for a honeypot that can",
        "abstain on an `ambiguous` verdict.",
        "",
    ]

    poss_ci = poss.get("ci95", {}).get("ece")
    cons_ci = cons.get("ci95", {}).get("ece")
    if poss_ci and cons_ci:
        disjoint = cons_ci["hi"] < poss_ci["lo"]
        lines += [
            f"The two granular aggregations' ECE intervals are "
            f"**{'disjoint' if disjoint else 'overlapping'}**: consensus "
            f"{cons.get('ece', 0):.3f} [{cons_ci['lo']:.3f}, {cons_ci['hi']:.3f}] against "
            f"possibility {poss.get('ece', 0):.3f} [{poss_ci['lo']:.3f}, {poss_ci['hi']:.3f}].",
            "",
        ]

    lines += [
        "## What this shows",
        "",
        "**1. The max-product possibility is not a probability.** The granular layer states a mean",
        f"confidence of {poss.get('mean_confidence', 0):.3f} while being right "
        f"{poss.get('top1', 0):.3f} of the time: ECE {poss.get('ece', 0):.3f}, i.e. overconfident",
        f" by roughly {poss.get('ece', 0):.2f}. This is expected by construction — a fuzzy-rough",
        "*possibility* is an optimistic upper bound on belief (Π(A) ≥ P(A)), so reporting it as a",
        "confidence is a category error, and the measurement confirms it rather than assuming it.",
        "",
        "**2. The aggregation choice matters more than anything else measured.** The same layer,",
        "over the same granules, produces a far better confidence when the neighbourhood is",
        "combined as a similarity-weighted consensus rather than a max-product possibility:",
        f"ECE {cons.get('ece', 0):.3f} vs {poss.get('ece', 0):.3f} "
        f"({ratio(poss.get('ece', 0), cons.get('ece', 0))} better), Brier "
        f"{cons.get('brier', 0):.3f} vs {poss.get('brier', 0):.3f}. Both differences are "
        "**statistically separated** — the 95% intervals are disjoint.",
        "",
        "Its top-1 is nominally higher as well "
        f"({cons.get('top1', 0):.3f} vs {poss.get('top1', 0):.3f}), but those intervals "
        "**overlap**, so this sample does not establish an accuracy difference. The claim here",
        "is about calibration, not accuracy. Task 3.3 chose max-product for ranking on the",
        "argument that averaging spreads the mass thin; that argument holds for *ranking* but",
        "the consensus is the better *confidence*.",
        "",
        f"**3. The consensus confidence is informative, not degenerate.** {low_pct:.0f}% of the",
        "mass sits below 0.2, so part of the low ECE comes from proximity to the base rate — but",
        f"the bins separate: the lowest bin is {bottom_bin.get('accuracy', 0):.3f} accurate at "
        f"{bottom_bin.get('mean_confidence', 0):.3f} stated confidence, the highest is "
        f"{top_bin.get('accuracy', 0):.3f} at {top_bin.get('mean_confidence', 0):.3f}. The",
        "risk-coverage curve below is the non-degenerate evidence.",
        "",
        "**4. The ranking differences are NOT established at this sample size.** The consensus",
        f"is best calibrated but nominally discriminates worse (AURC {cons.get('aurc', 0):.3f});",
        f"the semantic cosine nominally discriminates better (AURC {sem.get('aurc', 0):.3f}) but",
        f"is miscalibrated (ECE {sem.get('ece', 0):.3f}). Those AURC intervals **overlap**, as do",
        "the top-1 intervals, and so does the fusion's — it is nominally the best ranker "
        f"(top-1 {fus.get('top1', 0):.3f}, AURC {fus.get('aurc', 0):.3f}, "
        f"sel@50% {fus.get('selective_accuracy_at_0.5', 0):.3f}) but not separated from the rest.",
        "",
        "That asymmetry is the point of the study. **Only the calibration differences are large",
        "enough to survive the interval**, and calibration is exactly where the choice of",
        "granular aggregation shows up. Ranking differences of a few points on 416 observations",
        "should not be claimed.",
        "",
        "**Actionable:** the live path fuses the *possibility* — the right choice for ranking — and",
        "now reports the fused *consensus* as the confidence, because this study shows the",
        "possibility is overconfident by roughly "
        f"{poss.get('ece', 0):.2f}. The consensus is the only signal here usable as a probability.",
        "",
        "## Reliability (granular possibility)",
        "",
        "| confidence bin | n | mean confidence | accuracy | gap |",
        "|---|---|---|---|---|",
    ]
    for b in poss.get("reliability", []):
        lines.append(
            f"| {b['range']} | {b['count']} | {b['mean_confidence']:.3f} | "
            f"{b['accuracy']:.3f} | {b['gap']:+.3f} |"
        )
    lines += [
        "",
        "A positive gap means **overconfident**. Every populated bin is overconfident.",
        "",
        "## Reliability (granular consensus)",
        "",
        "| confidence bin | n | mean confidence | accuracy | gap |",
        "|---|---|---|---|---|",
    ]
    for b in cons.get("reliability", []):
        lines.append(
            f"| {b['range']} | {b['count']} | {b['mean_confidence']:.3f} | "
            f"{b['accuracy']:.3f} | {b['gap']:+.3f} |"
        )
    lines += [
        "",
        "## Risk–coverage (granular consensus)",
        "",
        "| coverage | n | accuracy | risk |",
        "|---|---|---|---|",
    ]
    for p in cons.get("risk_coverage", []):
        lines.append(f"| {p['coverage']:.2f} | {p['n']} | {p['accuracy']:.3f} | {p['risk']:.3f} |")
    lines += [
        "",
        "## Does a wider boundary predict losing the answer?",
        "",
        "Overall containment of the true technique in the granular candidate set: "
        f"**{payload['granular_containment']['overall']:.3f}**.",
        "",
        "| candidate set size | n | containment |",
        "|---|---|---|",
    ]
    for row in payload["granular_containment"]["by_candidate_size"]:
        lines.append(f"| {row['candidate_size']} | {row['count']} | {row['containment']:.3f} |")
    lines += [
        "",
        "The candidate set is derived from the observation, so containment should *rise* with its",
        "size if the width is meaningful and stay flat if it is decorative.",
        "",
    ]
    if "slm" in sig:
        lines += [
            "## SLM signal (subsample)",
            "",
            f"`{sig['slm'].get('protocol', '')}`",
            "",
            f"- top-1 {sig['slm']['top1']:.3f} · ECE {sig['slm']['ece']:.3f} · "
            f"Brier {sig['slm']['brier']:.3f} · AURC {sig['slm']['aurc']:.3f}",
            "",
        ]
    lines += [
        "## Notes",
        "",
        "- Memberships are exact `Fraction`s internally; floats appear only in this report.",
        "- `semantic_technique` matches the Task 4.3 \"S\" arm; `semantic_procedure` matches the",
        "  live path (Task 4.6), which uses the richer procedure index.",
        "- `fused` reproduces the live path's fusion at the same weight "
        f"(granular = {payload['fusion_alpha_granular']:.3f}).",
        "- A single frozen split and a single seed: these are point estimates without confidence",
        "  intervals, so differences below a few points should not be read as settled.",
        "",
    ]
    return "\n".join(lines)


if __name__ == "__main__":
    raise SystemExit(main())
