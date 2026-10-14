# Task 4.3 (scope) — the four named configs, like-for-like

The scope's Task 4.3 names four configs — **SLM-only**, **SLM + KG**, **Rough/Fuzzy + KG**, **Full granular neuro-symbolic** — and this is that comparison. One small chat model (`richardyoung/qwen2.5-3b-instruct-abliterated:latest`) fills every SLM role, so the only thing that varies between rows 1, 2 and 4 is the architecture. Every row is scored over the **identical frozen replay** (253 sessions / 398 observations) at **matched candidate budgets** `K in {1,3,5,10,20,50}` and under **both** label-space conditions. Two reference rows are added below the four, because a comparison that hid the strongest baseline would be flattering and incomplete.

## Open vocabulary

| config | top-1 | top-3 | @1 | @3 | @5 | @10 | @20 | @50 | native | cands | latency ms | macro F1 | TTPs/sess |
|---|---|---|---|---|---|---|---|---|---|---|
| 1. SLM-only | 0.048 | 0.060 | 0.048 | 0.060 | 0.063 | 0.070 | 0.070 | 0.070 | 0.070 | 3.1 | 5378 | 0.054 | 1.18 |
| 2. SLM + KG | 0.040 | 0.063 | 0.040 | 0.063 | 0.068 | 0.070 | 0.070 | 0.070 | 0.070 | 3.1 | 5378 | 0.042 | 1.20 |
| 3. Rough/Fuzzy + KG | 0.108 | 0.204 | 0.108 | 0.204 | 0.264 | 0.329 | 0.457 | 0.555 | 0.555 | 31.3 | 6 | 0.041 | 1.44 |
| 4. Full granular neuro-symbolic | 0.146 | 0.209 | 0.146 | 0.209 | 0.239 | 0.327 | 0.452 | 0.555 | 0.555 | 31.3 | 5479 | 0.092 | 1.48 |
| ref: Rough/Fuzzy granular (no KG) | 0.111 | 0.204 | 0.111 | 0.204 | 0.266 | 0.327 | 0.452 | 0.555 | 0.555 | 31.3 | 6 | 0.045 | 1.45 |
| ref: semantic retrieval | 0.209 | 0.359 | 0.209 | 0.359 | 0.405 | 0.477 | 0.545 | 0.676 | 0.405 | 5.0 | 33 | 0.171 | 1.47 |

## Closed vocabulary (the 344 train techniques)

| config | top-1 | top-3 | @1 | @3 | @5 | @10 | @20 | @50 | native | cands | latency ms | macro F1 | TTPs/sess |
|---|---|---|---|---|---|---|---|---|---|---|
| 1. SLM-only | 0.048 | 0.060 | 0.048 | 0.060 | 0.063 | 0.070 | 0.070 | 0.070 | 0.070 | 2.4 | 5378 | 0.054 | 1.15 |
| 2. SLM + KG | 0.040 | 0.065 | 0.040 | 0.065 | 0.068 | 0.070 | 0.070 | 0.070 | 0.070 | 2.4 | 5378 | 0.043 | 1.17 |
| 3. Rough/Fuzzy + KG | 0.108 | 0.204 | 0.108 | 0.204 | 0.264 | 0.329 | 0.457 | 0.555 | 0.555 | 31.3 | 6 | 0.041 | 1.44 |
| 4. Full granular neuro-symbolic | 0.146 | 0.209 | 0.146 | 0.209 | 0.239 | 0.327 | 0.452 | 0.555 | 0.555 | 31.3 | 5479 | 0.092 | 1.48 |
| ref: Rough/Fuzzy granular (no KG) | 0.111 | 0.204 | 0.111 | 0.204 | 0.266 | 0.327 | 0.452 | 0.555 | 0.555 | 31.3 | 5 | 0.045 | 1.45 |
| ref: semantic retrieval | 0.231 | 0.377 | 0.231 | 0.377 | 0.435 | 0.495 | 0.593 | 0.734 | 0.405 | 3.8 | 3 | 0.208 | 1.46 |

## What this shows

- **open** — best top-1: `ref: semantic retrieval` at 20.9%
  - the **knowledge graph** moves SLM-only 4.8% -> 4.0% (-0.8%)
  - adding the **granular candidate layer** to SLM+KG moves 4.0% -> 14.6% (+10.6%)
  - the **SLM re-rank** on top of Rough/Fuzzy + KG moves 10.8% -> 14.6% (+3.8%)
- **closed** — best top-1: `ref: semantic retrieval` at 23.1%
  - the **knowledge graph** moves SLM-only 4.8% -> 4.0% (-0.8%)
  - adding the **granular candidate layer** to SLM+KG moves 4.0% -> 14.6% (+10.6%)
  - the **SLM re-rank** on top of Rough/Fuzzy + KG moves 10.8% -> 14.6% (+3.8%)

## Protocol

- model: `richardyoung/qwen2.5-3b-instruct-abliterated:latest` via Ollama `http://127.0.0.1:11434`, `temperature=0`, `max_tokens=512`; every reply memoised to `data/processed/slm_cache_scope_*.json` as committed evidence
- SLM-only / SLM+KG vocabulary: the **697** active ATT&CK techniques (a hallucinated id is dropped, not counted)
- **the latency column for the three SLM rows is the measured SEQUENTIAL per-command cost** (5378 ms for open recall, 5479 ms for re-rank) — what one command costs when it is the only call in flight. The sweep itself fills its cache with a concurrent prefetch for throughput, and reporting that throughput (~1.1 s/call at 8 workers) as the latency would flatter the config. The two deterministic rows never call a model, so their harness latency is the real one.
- `containment@K` for the two SLM-only rows is **capped by the model's own output length** (<=8 ids); that cap is a property of the config, not a scoring artefact, and is reported rather than normalised away.

