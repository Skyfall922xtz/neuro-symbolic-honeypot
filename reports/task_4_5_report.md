# Task 4.5 — Metrics Consolidation

Generated: 2026-10-09T05:32:34Z (UTC)

This is the single authoritative metrics table for the project. Every number is drawn from the committed evaluation artifacts (Task 4.3 ablation, Task 4.4 closed loop, Tasks 2.2/2.3 rough-fuzzy analysis); only precision@K, F1@K and the overhead ratios are derived composites. No model inference is re-run here.

## Headline

- **Classification is won by semantic retrieval**, not the granular layer: top-1 23.1% (semantic) vs 11.1% (granular) under the closed vocabulary — the granular arm captures only 47.8% of semantic's accuracy while costing ~2× the latency.
- **The adaptive claim holds**: the granular-adaptive response policy keeps the attacker 3.94 turns vs 3.17 for the static honeypot (**+0.78, +24.6%**) and 3.94 vs 3.00 for always-stall, reaching **70.6% of the oracle ceiling** (the remaining gap is classification error, not the response policy).
- **The data is genuinely ambiguous**: 66.0% of labelled records land in the rough-fuzzy boundary (not the certain region), which is exactly why a single top-1 guess is weak and the candidate-set / dwell-time framing matters.

## 1. Classification — accuracy, precision, recall, F1

Top-1 is the accuracy. Macro P/R/F1 are over the 344-class test distribution (single top-1 prediction per observation); micro P/R/F1 collapse to accuracy because each observation has exactly one label and one prediction. Both label-space conditions are reported: **closed** = the 344 train techniques only (fair comparison); **open** = the full 697-technique semantic index span.

### Closed vocabulary

| arm | accuracy (top-1) | macro P | macro R | macro F1 | micro P/R/F1 | containment@native | mean lat (ms) | +embed (ms) | mean cand | TTP/sess |
|---|---|---|---|---|---|---|---|---|---|---|
| A: static (majority class) | 2.0% | 0.000 | 0.004 | 0.000 | 2.0% | 2.0% | 0.00 | 0.00 | 1.0 | 1.00 |
| S: semantic retrieval | 23.1% | 0.182 | 0.243 | 0.208 | 23.1% | 40.5% | 2.62 | 2.62 | 3.8 | 1.46 |
| D: rough-fuzzy granular | 11.1% | 0.032 | 0.075 | 0.045 | 11.1% | 55.5% | 5.20 | 5.20 | 31.3 | 1.45 |
| RF+KG: symbolic re-rank | 10.8% | 0.028 | 0.073 | 0.041 | 10.8% | 55.5% | 5.36 | 5.36 | 31.3 | 1.44 |
| FULL: granular + 3B SLM re-rank (online) | 10.6% | 0.052 | 0.081 | 0.063 | 10.6% | 55.5% | 5.55 | 5.55 | 31.3 | 1.49 |

### Open vocabulary

| arm | accuracy (top-1) | macro P | macro R | macro F1 | micro P/R/F1 | containment@native | mean lat (ms) | +embed (ms) | mean cand | TTP/sess |
|---|---|---|---|---|---|---|---|---|---|---|
| A: static (majority class) | 2.0% | 0.000 | 0.004 | 0.000 | 2.0% | 2.0% | 0.00 | 0.00 | 1.0 | 1.00 |
| S: semantic retrieval | 20.9% | 0.155 | 0.190 | 0.171 | 20.9% | 40.5% | 2.82 | 109.52 | 5.0 | 1.47 |
| D: rough-fuzzy granular | 11.1% | 0.032 | 0.075 | 0.045 | 11.1% | 55.5% | 4.73 | 4.73 | 31.3 | 1.45 |
| RF+KG: symbolic re-rank | 10.8% | 0.028 | 0.073 | 0.041 | 10.8% | 55.5% | 5.79 | 5.79 | 31.3 | 1.44 |
| FULL: granular + 3B SLM re-rank (online) | 10.6% | 0.052 | 0.081 | 0.063 | 10.6% | 55.5% | 4971.89 | 4971.89 | 31.3 | 1.49 |

## 2. Matched-budget recall@K, precision@K, F1@K

Comparing arms at their *own* native candidate-set size is not a controlled comparison (granular emits ~31 candidates, semantic 5). Every arm is therefore also scored as recall@K on its ordered hypothesis list for the same K. precision@K and F1@K are the single-relevant ranking derivatives (P@K = R@K / K).

**S: semantic retrieval — matched-budget recall / precision / F1 (closed vocabulary)**

| K | recall@K | precision@K | F1@K |
|---|---|---|---|
| 1 | 23.1% | 0.2312 | 0.2312 |
| 3 | 37.7% | 0.1256 | 0.1885 |
| 5 | 43.5% | 0.0869 | 0.1449 |
| 10 | 49.5% | 0.0495 | 0.0900 |
| 20 | 59.3% | 0.0296 | 0.0565 |
| 50 | 73.4% | 0.0147 | 0.0288 |

**D: rough-fuzzy granular — matched-budget recall / precision / F1 (closed vocabulary)**

| K | recall@K | precision@K | F1@K |
|---|---|---|---|
| 1 | 11.1% | 0.1106 | 0.1106 |
| 3 | 20.3% | 0.0678 | 0.1017 |
| 5 | 26.6% | 0.0533 | 0.0888 |
| 10 | 32.7% | 0.0327 | 0.0594 |
| 20 | 45.2% | 0.0226 | 0.0431 |
| 50 | 55.5% | 0.0111 | 0.0218 |

**RF+KG: symbolic re-rank — matched-budget recall / precision / F1 (closed vocabulary)**

| K | recall@K | precision@K | F1@K |
|---|---|---|---|
| 1 | 10.8% | 0.1080 | 0.1080 |
| 3 | 20.3% | 0.0678 | 0.1017 |
| 5 | 26.4% | 0.0528 | 0.0879 |
| 10 | 32.9% | 0.0329 | 0.0598 |
| 20 | 45.7% | 0.0229 | 0.0436 |
| 50 | 55.5% | 0.0111 | 0.0218 |

**FULL: granular + 3B SLM re-rank (online) — matched-budget recall / precision / F1 (closed vocabulary)**

| K | recall@K | precision@K | F1@K |
|---|---|---|---|
| 1 | 10.5% | 0.1055 | 0.1055 |
| 3 | 18.6% | 0.0620 | 0.0930 |
| 5 | 24.4% | 0.0487 | 0.0812 |
| 10 | 32.7% | 0.0327 | 0.0594 |
| 20 | 45.2% | 0.0226 | 0.0431 |
| 50 | 55.5% | 0.0111 | 0.0218 |

**A: static (majority class) — matched-budget recall / precision / F1 (closed vocabulary)**

| K | recall@K | precision@K | F1@K |
|---|---|---|---|
| 1 | 2.0% | 0.0201 | 0.0201 |
| 3 | 6.0% | 0.0201 | 0.0301 |
| 5 | 9.6% | 0.0191 | 0.0318 |
| 10 | 15.8% | 0.0158 | 0.0288 |
| 20 | 24.1% | 0.0121 | 0.0230 |
| 50 | 42.2% | 0.0084 | 0.0166 |

## 3. Ambiguity & boundary coverage (rough-fuzzy, Task 2.3)

Over 1878 labelled records, the rough-fuzzy boundary leaves 34.0% **certain** and 66.0% **ambiguous** (boundary region). The variable-precision sweep shows certainty grows as the acceptance threshold beta tightens:

| beta | pct certain | boundary records | upper-approx records |
|---|---|---|---|
| 1 | 34.0% | 6659 | 7298 |
| 9/10 | 34.0% | 3329 | 3968 |
| 3/4 | 37.8% | 1432 | 2141 |
| 2/3 | 47.2% | 724 | 1611 |
| 3/5 | 49.4% | 587 | 1515 |

## 4. Granular lattice — purity ramp (Task 2.2)

Coarsening from a single behavioural family up to the full condition set moves mean granule purity from ~0.24 to ~0.82, i.e. the representation becomes decidable only at finer granularity. This is the structural reason the granular layer trades accuracy for a defensible candidate set rather than a single guess.

| level | attributes | granules | certain | ambiguous | mean purity | mean size | singletons |
|---|---|---|---|---|---|---|---|
| L1 family | binary_family | 13 | 1 | 12 | 0.239 | 144.5 | 1 |
| L2 +platform | binary_family, platform_group | 45 | 6 | 39 | 0.375 | 41.7 | 5 |
| L3 +executor+elevation | binary_family, platform_group, executor, elevation_required | 128 | 30 | 98 | 0.497 | 14.7 | 23 |
| L4 +network+pipe+path | binary_family, platform_group, executor, elevation_required, has_network, has_pipe_or_redirect, has_path | 403 | 172 | 231 | 0.655 | 4.7 | 151 |
| L5 full condition set | binary_family, platform_group, executor, elevation_required, has_network, has_pipe_or_redirect, has_path, command_length_bucket, arg_count_bucket | 830 | 548 | 282 | 0.818 | 2.3 | 485 |

## 5. Closed-loop dwell, coherence & intelligence yield (Task 4.4)

Every controller runs the **same** classifier; only the response policy varies, so a dwell-time difference is attributable to the policy. Coherence = the action targets the behaviour the attacker is actually exhibiting; suspicion rises on incoherence and on repeating the same action, and the attacker abandons at suspicion ≥ 1.0. Intelligence yield (named) = distinct top techniques surfaced per session; the candidate-set recall (containment@~25) is the defender-facing recall, reported in §1.

| controller | dwell (turns) | completion | coherence | final suspicion | candidate reduction | intelligence yield (named) | uncertainty reduction |
|---|---|---|---|---|---|---|---|
| static (expose_system_inventory) | 3.17 | 2.0% | 3.2% | 1.198 | 6.80 | 1.35 | 0.725 |
| fixed stall | 3.00 | 0.0% | 0.0% | 1.220 | 6.79 | 1.34 | 0.721 |
| granular adaptive | 3.94 | 14.2% | 17.0% | 1.021 | 6.83 | 1.36 | 0.735 |
| oracle (upper bound) | 5.58 | 42.3% | 47.4% | 0.692 | 6.87 | 1.41 | 0.748 |

## 6. Latency & overhead

`mean_latency_ms` is the hot path (embeddings pre-warmed); `mean_latency_with_embed_ms` adds the amortised embed cost a deployment pays on a fresh command. Overhead makes the trade explicit:

| overhead quantity | value | interpretation |
|---|---|---|
| latency ratio: granular / semantic | 1.98× | granular is ~2× the hot-path cost of semantic retrieval |
| latency ratio: FULL(3B) / semantic (hot-path) | 1762.98× | the SLM re-rank is ~1760× semantic hot-path latency (~45× including embed) |
| latency ratio: FULL(3B) / granular | 955.62× | the SLM dominates the granular layer's own cost |
| candidate-set overhead: granular / semantic | 8.17× | granular surfaces ~8× more candidates to triage downstream |
| accuracy ratio: granular / semantic | 0.478 | granular captures only ~48% of semantic's top-1 |
| accuracy ratio: FULL(3B) / semantic | 0.457 | the 3B re-rank does not recover semantic's accuracy |

> Note: the FULL(3B) arm's per-observation latency in the **closed** table (§1) is 5.55 ms because the SLM is only invoked in the **open** pass and the closed numbers reuse those predictions; the honest SLM cost is the open value (4972 ms), which the overhead ratios above use.

## 7. SLM re-rank analysis (the neuro-symbolic bridge)

- **Online 3B (`llama3.2`)**: top-1 10.6% vs the granular layer's 11.1%; net truth movement -8 (43 up / 51 down); unparsed rate 14.1%. Confidence is directionally calibrated (0.78 correct vs 0.67 wrong) but that does not rescue it.
- **Offline 27B (`bonsai`)** on the deterministic offline subsample (20 paired model calls): top-1 15.0% vs granular 0.0%; net movement +3; 0% unparsed. The sample is far too small to claim — a direction for future work, not a result.

## 8. What these metrics do and do not prove

- **Proven:** under a matched budget and a controlled label space, semantic retrieval is the stronger *classifier*; the granular layer's value is a defensible, explainable candidate set plus the *adaptive* dwell-time gain, which is the project's central claim and is robust across 12 sensitivity settings.
- **Not proven / caveats:** the closed loop cycles a short scripted repertoire (max 8 turns), so evidence accumulation is a floor, not a ceiling; the SLM re-rank is net-negative at 3B and merely directional at 27B (n=18); all of this is scripted replay, not live attackers, by design (reproducibility).

---
Sources: `ablation.json`, `closed_loop.json`, `approximations.json`, `granules.json`, `behavior_dataset_stats.json`, `slm_analysis_*.json`. Computed by `scripts/44_consolidate_metrics.py` → `metrics_consolidated.json`.
