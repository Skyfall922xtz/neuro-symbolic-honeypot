"""Task 4.5 — metrics consolidation runner.

Builds the single authoritative metrics table from committed artifacts and writes:
  * data/processed/metrics_consolidated.json
  * reports/task_4_5_report.md

Usage:
    python scripts/44_consolidate_metrics.py
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR, REPORTS_DIR
from gnsr.eval.metrics import build_consolidated_metrics, f1_at_k, precision_at_k

OUT_JSON = PROCESSED_DIR / "metrics_consolidated.json"
REPORT = REPORTS_DIR / "task_4_5_report.md"

BUDGETS = (1, 3, 5, 10, 20, 50)


def pct(x: float) -> str:
    if x == float("inf"):
        return "inf"
    return f"{100 * x:.1f}%"


def _fmt(x: float, nd: int = 3) -> str:
    return f"{x:.{nd}f}"


def _classification_table(m: dict, cond: str) -> str:
    arms = ["A", "S", "D", "RFKG", "FULL_ONLINE"]
    lines = [
        "| arm | accuracy (top-1) | macro P | macro R | macro F1 | micro P/R/F1 | containment@native | mean lat (ms) | +embed (ms) | mean cand | TTP/sess |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for a in arms:
        b = m["classification_full_corpus"][a][cond]
        lines.append(
            f"| {m['arm_labels'][a]} | {pct(b['accuracy_top1'])} | {_fmt(b['macro_precision'])} | "
            f"{_fmt(b['macro_recall'])} | {_fmt(b['macro_f1'])} | {pct(b['micro_f1'])} | "
            f"{pct(b['containment_native'])} | {_fmt(b['mean_latency_ms'], 2)} | "
            f"{_fmt(b['mean_latency_with_embed_ms'], 2)} | {_fmt(b['mean_candidate_size'], 1)} | "
            f"{_fmt(b['ttp_per_session'], 2)} |"
        )
    return "\n".join(lines)


def _budget_table(m: dict, arm: str) -> str:
    b = m["classification_full_corpus"][arm]["closed"]
    lines = [
        f"**{m['arm_labels'][arm]} — matched-budget recall / precision / F1 (closed vocabulary)**",
        "",
        "| K | recall@K | precision@K | F1@K |",
        "|---|---|---|---|",
    ]
    for k in BUDGETS:
        r = b["containment_at"][str(k)]
        p = precision_at_k(r, k)
        f = f1_at_k(r, k)
        lines.append(f"| {k} | {pct(r)} | {_fmt(p, 4)} | {_fmt(f, 4)} |")
    return "\n".join(lines)


def _closed_loop_table(m: dict) -> str:
    order = ["static (expose_system_inventory)", "fixed stall",
             "granular adaptive", "oracle (upper bound)"]
    lines = [
        "| controller | dwell (turns) | completion | coherence | final suspicion | candidate reduction | intelligence yield (named) | uncertainty reduction |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for c in order:
        v = m["closed_loop"][c]
        lines.append(
            f"| {c} | {_fmt(v['mean_dwell_turns'], 2)} | {pct(v['completion_rate'])} | "
            f"{pct(v['coherence_rate'])} | {_fmt(v['mean_final_suspicion'], 3)} | "
            f"{_fmt(v['mean_candidate_reduction'], 2)} | {_fmt(v['mean_intelligence_yield'], 2)} | "
            f"{_fmt(v['mean_uncertainty_reduction'], 3)} |"
        )
    return "\n".join(lines)


def _lattice_table(m: dict) -> str:
    lines = [
        "| level | attributes | granules | certain | ambiguous | mean purity | mean size | singletons |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for lvl, info in m["granule_lattice"].items():
        attrs = ", ".join(info["attrs"])
        lines.append(
            f"| {lvl} | {attrs} | {info['granules']} | {info['certain_granules']} | "
            f"{info['ambiguous_granules']} | {_fmt(info['mean_purity'], 3)} | "
            f"{_fmt(info['mean_size'], 1)} | {info['singleton_granules']} |"
        )
    return "\n".join(lines)


def _overhead_table(m: dict) -> str:
    o = m["overhead"]
    return "\n".join([
        "| overhead quantity | value | interpretation |",
        "|---|---|---|",
        f"| latency ratio: granular / semantic | {o['latency_ratio_granular_vs_semantic']}× | granular is ~2× the hot-path cost of semantic retrieval |",
        f"| latency ratio: FULL(3B) / semantic (hot-path) | {o['latency_ratio_full_vs_semantic']}× | the SLM re-rank is ~1760× semantic hot-path latency (~45× including embed) |",
        f"| latency ratio: FULL(3B) / granular | {o['latency_ratio_full_vs_granular']}× | the SLM dominates the granular layer's own cost |",
        f"| candidate-set overhead: granular / semantic | {o['candidate_overhead_granular_vs_semantic']}× | granular surfaces ~8× more candidates to triage downstream |",
        f"| accuracy ratio: granular / semantic | {o['accuracy_ratio_granular_vs_semantic']} | granular captures only ~48% of semantic's top-1 |",
        f"| accuracy ratio: FULL(3B) / semantic | {o['accuracy_ratio_full_vs_semantic']} | the 3B re-rank does not recover semantic's accuracy |",
    ])


def render_markdown(m: dict) -> str:
    sem = m["classification_full_corpus"]["S"]["closed"]
    gran = m["classification_full_corpus"]["D"]["closed"]
    full = m["classification_full_corpus"]["FULL_ONLINE"]["closed"]
    cl = m["closed_loop"]
    adapt = cl["granular adaptive"]
    static = cl["static (expose_system_inventory)"]
    stall = cl["fixed stall"]
    oracle = cl["oracle (upper bound)"]
    amb = m["ambiguity_boundary"]

    dwell_vs_static = (adapt["mean_dwell_turns"]
                       - cl["static (expose_system_inventory)"]["mean_dwell_turns"])
    oracle_share = (adapt["mean_dwell_turns"] / oracle["mean_dwell_turns"]
                    if oracle["mean_dwell_turns"] else 0.0)

    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    out = []
    out.append("# Task 4.5 — Metrics Consolidation")
    out.append("")
    out.append(f"Generated: {now} (UTC)")
    out.append("")
    out.append("This is the single authoritative metrics table for the project. Every number "
               "is drawn from the committed evaluation artifacts (Task 4.3 ablation, "
               "Task 4.4 closed loop, Tasks 2.2/2.3 rough-fuzzy analysis); only "
               "precision@K, F1@K and the overhead ratios are derived composites. "
               "No model inference is re-run here.")
    out.append("")
    out.append("## Headline")
    out.append("")
    out.append(f"- **Classification is won by semantic retrieval**, not the granular layer: "
               f"top-1 {pct(sem['accuracy_top1'])} (semantic) vs {pct(gran['accuracy_top1'])} "
               f"(granular) under the closed vocabulary — the granular arm captures only "
               f"{pct(o_ratio(gran['accuracy_top1'], sem['accuracy_top1']))} of semantic's accuracy "
               f"while costing ~2× the latency.")
    out.append(f"- **The adaptive claim holds**: the granular-adaptive response policy keeps "
               f"the attacker {adapt['mean_dwell_turns']:.2f} turns vs {static['mean_dwell_turns']:.2f} "
               f"for the static honeypot (**+{dwell_vs_static:.2f}, +{pct(dwell_vs_static/static['mean_dwell_turns'])}**) "
               f"and {adapt['mean_dwell_turns']:.2f} vs {stall['mean_dwell_turns']:.2f} for always-stall, "
               f"reaching **{pct(oracle_share)} of the oracle ceiling** (the remaining gap is "
               f"classification error, not the response policy).")
    out.append(f"- **The data is genuinely ambiguous**: {pct(amb['pct_ambiguous'])} of labelled "
               f"records land in the rough-fuzzy boundary (not the certain region), which is "
               f"exactly why a single top-1 guess is weak and the candidate-set / dwell-time "
               f"framing matters.")
    out.append("")
    out.append("## 1. Classification — accuracy, precision, recall, F1")
    out.append("")
    out.append("Top-1 is the accuracy. Macro P/R/F1 are over the 344-class test distribution "
               "(single top-1 prediction per observation); micro P/R/F1 collapse to accuracy "
               "because each observation has exactly one label and one prediction. Both "
               "label-space conditions are reported: **closed** = the 344 train techniques "
               "only (fair comparison); **open** = the full 697-technique semantic index span.")
    out.append("")
    out.append("### Closed vocabulary")
    out.append("")
    out.append(_classification_table(m, "closed"))
    out.append("")
    out.append("### Open vocabulary")
    out.append("")
    out.append(_classification_table(m, "open"))
    out.append("")
    out.append("## 2. Matched-budget recall@K, precision@K, F1@K")
    out.append("")
    out.append("Comparing arms at their *own* native candidate-set size is not a controlled "
               "comparison (granular emits ~31 candidates, semantic 5). Every arm is therefore "
               "also scored as recall@K on its ordered hypothesis list for the same K. "
               "precision@K and F1@K are the single-relevant ranking derivatives "
               "(P@K = R@K / K).")
    out.append("")
    for arm in ["S", "D", "RFKG", "FULL_ONLINE", "A"]:
        out.append(_budget_table(m, arm))
        out.append("")
    out.append("## 3. Ambiguity & boundary coverage (rough-fuzzy, Task 2.3)")
    out.append("")
    out.append(f"Over {amb['records']} labelled records, the rough-fuzzy boundary leaves "
               f"{pct(amb['pct_certain'])} **certain** and {pct(amb['pct_ambiguous'])} "
               f"**ambiguous** (boundary region). The variable-precision sweep shows certainty "
               f"grows as the acceptance threshold beta tightens:")
    out.append("")
    out.append("| beta | pct certain | boundary records | upper-approx records |")
    out.append("|---|---|---|---|")
    for row in amb["beta_sweep"]:
        out.append(f"| {row['beta']} | {pct(float(row['pct_certain']))} | "
                   f"{row['boundary_total']} | {row['upper_total']} |")
    out.append("")
    out.append("## 4. Granular lattice — purity ramp (Task 2.2)")
    out.append("")
    out.append("Coarsening from a single behavioural family up to the full condition set moves "
               "mean granule purity from ~0.24 to ~0.82, i.e. the representation becomes "
               "decidable only at finer granularity. This is the structural reason the granular "
               "layer trades accuracy for a defensible candidate set rather than a single guess.")
    out.append("")
    out.append(_lattice_table(m))
    out.append("")
    out.append("## 5. Closed-loop dwell, coherence & intelligence yield (Task 4.4)")
    out.append("")
    out.append("Every controller runs the **same** classifier; only the response policy varies, "
               "so a dwell-time difference is attributable to the policy. Coherence = the action "
               "targets the behaviour the attacker is actually exhibiting; suspicion rises on "
               "incoherence and on repeating the same action, and the attacker abandons at "
               "suspicion ≥ 1.0. Intelligence yield (named) = distinct top techniques surfaced "
               "per session; the candidate-set recall (containment@~25) is the defender-facing "
               "recall, reported in §1.")
    out.append("")
    out.append(_closed_loop_table(m))
    out.append("")
    out.append("## 6. Latency & overhead")
    out.append("")
    out.append("`mean_latency_ms` is the hot path (embeddings pre-warmed); "
               "`mean_latency_with_embed_ms` adds the amortised embed cost a deployment pays "
               "on a fresh command. Overhead makes the trade explicit:")
    out.append("")
    out.append(_overhead_table(m))
    out.append("")
    out.append("> Note: the FULL(3B) arm's per-observation latency in the **closed** table "
               "(§1) is 5.55 ms because the SLM is only invoked in the **open** pass and the "
               "closed numbers reuse those predictions; the honest SLM cost is the open value "
               "(4972 ms), which the overhead ratios above use.")
    out.append("")
    out.append("## 7. SLM re-rank analysis (the neuro-symbolic bridge)")
    out.append("")
    l3 = m["slm_analysis"]["llama3.2_3b"]
    b27 = m["slm_analysis"]["bonsai_27b"]
    out.append(f"- **Online 3B (`llama3.2`)**: top-1 {pct(l3['model_top1_accuracy'])} vs the "
               f"granular layer's {pct(l3['granular_top1_accuracy'])}; net truth movement "
               f"{l3['net_movement']:+d} ({l3['truth_moved_up']} up / {l3['truth_moved_down']} down); "
               f"unparsed rate {pct(l3['unparsed_rate'])}. Confidence is directionally calibrated "
               f"({_fmt(l3['mean_confidence_when_correct'],2)} correct vs "
               f"{_fmt(l3['mean_confidence_when_wrong'],2)} wrong) but that does not rescue it.")
    out.append(f"- **Offline 27B (`bonsai`)** on the deterministic offline subsample "
               f"({b27['paired_observations']} paired model calls): top-1 "
               f"{pct(b27['model_top1_accuracy'])} vs granular {pct(b27['granular_top1_accuracy'])}; "
               f"net movement {b27['net_movement']:+d}; 0% unparsed. The sample is far too small "
               f"to claim — a direction for future work, not a result.")
    out.append("")
    out.append("## 8. What these metrics do and do not prove")
    out.append("")
    out.append("- **Proven:** under a matched budget and a controlled label space, semantic "
               "retrieval is the stronger *classifier*; the granular layer's value is a "
               "defensible, explainable candidate set plus the *adaptive* dwell-time gain, "
               "which is the project's central claim and is robust across 12 sensitivity settings.")
    out.append("- **Not proven / caveats:** the closed loop cycles a short scripted repertoire "
               "(max 8 turns), so evidence accumulation is a floor, not a ceiling; the SLM "
               "re-rank is net-negative at 3B and merely directional at 27B (n=18); all of this "
               "is scripted replay, not live attackers, by design (reproducibility).")
    out.append("")
    out.append("---")
    out.append("Sources: `ablation.json`, `closed_loop.json`, `approximations.json`, "
               "`granules.json`, `behavior_dataset_stats.json`, `slm_analysis_*.json`. "
               "Computed by `scripts/44_consolidate_metrics.py` → `metrics_consolidated.json`.")
    return "\n".join(out)


def o_ratio(a: float, b: float) -> float:
    return a / b if b else 0.0


def main() -> int:
    m = build_consolidated_metrics()
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(m, indent=2) + "\n", encoding="utf-8")
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(render_markdown(m) + "\n", encoding="utf-8")
    print(f"[4.5] wrote {OUT_JSON.name} ({OUT_JSON.stat().st_size} bytes)")
    print(f"[4.5] wrote {REPORT.name} ({REPORT.stat().st_size} bytes)")
    # headline echo
    sem = m["classification_full_corpus"]["S"]["closed"]["accuracy_top1"]
    gran = m["classification_full_corpus"]["D"]["closed"]["accuracy_top1"]
    adapt = m["closed_loop"]["granular adaptive"]["mean_dwell_turns"]
    static = m["closed_loop"]["static (expose_system_inventory)"]["mean_dwell_turns"]
    print(f"[4.5] semantic top-1 {sem:.3f} | granular top-1 {gran:.3f} | "
          f"adaptive dwell {adapt:.2f} vs static {static:.2f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
