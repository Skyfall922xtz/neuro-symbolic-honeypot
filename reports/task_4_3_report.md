# Task 4.3 — Ablation (A / S / D / RF+KG / FULL)

Every arm is scored over **identical scripted sessions** at **matched candidate budgets** `K in {1,3,5,10,20,50}` and under **both** an open and a closed label space. Native-set containment is reported but is not the cross-arm headline (see Task 4.0).

## Full corpus — open vocabulary

| arm | top-1 | top-3 | @1 | @3 | @5 | @10 | @20 | @50 | native | cands | latency ms | macro F1 | TTPs/sess |
|---|---|---|---|---|---|---|---|---|---|---|
| A: static (majority class) | 0.020 | 0.060 | 0.020 | 0.060 | 0.095 | 0.158 | 0.241 | 0.422 | 0.020 | 1.0 | 0 | 0.000 | 1.00 |
| S: semantic retrieval | 0.209 | 0.359 | 0.209 | 0.359 | 0.405 | 0.477 | 0.545 | 0.676 | 0.405 | 5.0 | 110 | 0.171 | 1.47 |
| D: rough-fuzzy granular (KG annotates only) | 0.111 | 0.204 | 0.111 | 0.204 | 0.266 | 0.327 | 0.452 | 0.555 | 0.555 | 31.3 | 5 | 0.045 | 1.45 |
| RF+KG: rough-fuzzy + symbolic tactic re-rank | 0.108 | 0.204 | 0.108 | 0.204 | 0.264 | 0.329 | 0.457 | 0.555 | 0.555 | 31.3 | 6 | 0.041 | 1.44 |
| FULL-online: granular+KG+llama3.2:latest | 0.106 | 0.186 | 0.106 | 0.186 | 0.244 | 0.327 | 0.452 | 0.555 | 0.555 | 31.3 | 4972 | 0.063 | 1.49 |

## Full corpus — closed vocabulary (the 344 train techniques)

| arm | top-1 | top-3 | @1 | @3 | @5 | @10 | @20 | @50 | native | cands | latency ms | macro F1 | TTPs/sess |
|---|---|---|---|---|---|---|---|---|---|---|
| A: static (majority class) | 0.020 | 0.060 | 0.020 | 0.060 | 0.095 | 0.158 | 0.241 | 0.422 | 0.020 | 1.0 | 0 | 0.000 | 1.00 |
| S: semantic retrieval | 0.231 | 0.377 | 0.231 | 0.377 | 0.435 | 0.495 | 0.593 | 0.734 | 0.405 | 3.8 | 3 | 0.208 | 1.46 |
| D: rough-fuzzy granular (KG annotates only) | 0.111 | 0.204 | 0.111 | 0.204 | 0.266 | 0.327 | 0.452 | 0.555 | 0.555 | 31.3 | 5 | 0.045 | 1.45 |
| RF+KG: rough-fuzzy + symbolic tactic re-rank | 0.108 | 0.204 | 0.108 | 0.204 | 0.264 | 0.329 | 0.457 | 0.555 | 0.555 | 31.3 | 5 | 0.041 | 1.44 |
| FULL-online: granular+KG+llama3.2:latest | 0.106 | 0.186 | 0.106 | 0.186 | 0.244 | 0.327 | 0.452 | 0.555 | 0.555 | 31.3 | 6 | 0.063 | 1.49 |

## Offline SLM arm — matched subsample

Protocol: **12 sessions / 18 observations**, deterministic stride sample, 8 candidates per call, thinking disabled. The other arms are re-run on the same subsample so the comparison is like-for-like.

| arm | top-1 | top-3 | @1 | @3 | @5 | @10 | @20 | @50 | native | cands | latency ms | macro F1 | TTPs/sess |
|---|---|---|---|---|---|---|---|---|---|---|
| A: static (majority class) | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.000 | 0.167 | 0.333 | 0.000 | 1.0 | 0 | 0.000 | 1.00 |
| D: rough-fuzzy granular (KG annotates only) | 0.000 | 0.000 | 0.000 | 0.000 | 0.056 | 0.222 | 0.333 | 0.389 | 0.389 | 32.7 | 5 | 0.000 | 1.50 |
| RF+KG: rough-fuzzy + symbolic tactic re-rank | 0.000 | 0.000 | 0.000 | 0.000 | 0.056 | 0.167 | 0.333 | 0.389 | 0.389 | 32.7 | 5 | 0.000 | 1.50 |
| FULL-offline: granular+KG+bonsai-27b | 0.167 | 0.167 | 0.167 | 0.167 | 0.167 | 0.222 | 0.333 | 0.389 | 0.389 | 32.7 | 9 | 0.059 | 1.42 |

## SLM protocol (as run, not as intended)

- **online**: `llama3.2:latest` via Ollama's OpenAI-compatible endpoint (`http://localhost:11434`), `temperature=0`, `max_tokens=512`, full replay. stats: `{'cache_entries': 394, 'cached_calls': 402, 'model_calls': 394}`
- **offline**: Ternary-Bonsai-2-27B-PTQ1_0 via llama-server (`http://127.0.0.1:8080`), `max_tokens=16384` (model ceiling), thinking disabled, deterministic subsample. stats: `{'cache_entries': 20, 'cached_calls': 20, 'model_calls': 16}`
- Every reply is memoised to `data/processed/slm_cache_*.json`; the caches are committed so the model's answers are reproducible evidence.

## What this shows

- **open vocabulary** — best top-1: `S: semantic retrieval` at 20.9%
  - the online SLM arm does NOT improve on the granular arm (10.6% vs 11.1%, -0.5%)
  - the symbolic re-rank moves top-1 by -0.3% vs the KG-free granular arm
- **closed vocabulary** — best top-1: `S: semantic retrieval` at 23.1%
  - the online SLM arm does NOT improve on the granular arm (10.6% vs 11.1%, -0.5%)
  - the symbolic re-rank moves top-1 by -0.3% vs the KG-free granular arm
- **offline (27B) on the subsample** — 16.7% vs granular 0.0% (+16.7%)

