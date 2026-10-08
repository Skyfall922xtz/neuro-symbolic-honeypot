# Roadmap — Granular Neuro-Symbolic Honeypot

Authoritative spec: `Neuro-symbolic honeypot project scope.md` (Rough/Fuzzy, 4 configs).
Horizon: 10 weeks, Oct–Dec 2026. **MVD = Phase 1 + Phase 2 + scripted evaluation.**

## Phase 1 — Knowledge graph (Oct, W1–3) — ✅ COMPLETE

- [x] **1.1** Parse MITRE ATT&CK STIX 2.1 *(gate 29/29)*
- [x] **1.2** Load into Neo4j (Docker) + Cypher queries *(gate 14/14)*
- [x] **1.3** Semantic search via Ollama embeddings `bge-m3` *(gate 15/15)*
- [x] **1.4** *(NEW)* Labeled behaviour dataset from Atomic Red Team
      *(1,878 records / 344 techniques, gate 14/14)*

## Phase 2 — Granular reasoning layer (W4–5)

- [x] **2.0** *(NEW)* Rough-Set smoke test on a 60-record subset *(gate 12/12)* —
      gamma(C,D) = 0.45, 30 classes, 1 reduct, core of 6 attributes
- [ ] **2.1** Collect / represent attacker observations — **must coarsen
      high-cardinality attributes** (`primary_binary` has 565 values and collapses
      the partition to near-singletons; discretize before use)
- [ ] **2.2** Build behavioural granules (equivalence classes)
- [ ] **2.3** Rough/Fuzzy reasoning: lower/upper approximation, boundary region
- [ ] **2.4** Attribute reduction / reducts

## Phase 3 — Neuro-symbolic reasoning engine (W6–7)

- [ ] **3.1** Log parser
- [ ] **3.2** `Reasoner` interface + stub (SLM deferred → Bonsai-2 Qwen via llama.cpp)
- [ ] **3.3** Granular + KG reasoning
- [ ] **3.4** Adaptive response generation

## Phase 4 — Evaluation (W8–10)

- [ ] **4.1** Deterministic replay harness (replaces real-attacker deployment)
- [ ] **4.2** Static/dumb baseline (a config of the same harness)
- [ ] **4.3** Ablation A/B/C/D
- [ ] **4.4** Metrics: accuracy, precision, recall, F1, ambiguity/boundary coverage, dwell time, intelligence yield, TTPs/session, latency, overhead

## Cut-lines (decided now, not in a panic later)

- Behind by end of **W5** → drop live deployment, keep offline replay.
- Behind by **W7** → drop the SLM, evaluate Rough-Fuzzy+KG vs KG-only.
- Phase 1 must land in **October** (Project #3 starts Nov 2026).

## Decision log

| Date | Decision |
|---|---|
| 2026-10-08 | Scope md is authoritative over the deck where they conflict (Rough/Fuzzy, 4 configs) |
| 2026-10-08 | Knowledge graph = Neo4j via Docker |
| 2026-10-08 | SLM deferred; user names it later (Bonsai-2 Qwen via llama.cpp) |
| 2026-10-08 | Embeddings via installed Ollama models, not torch/all-MiniLM |
| 2026-10-08 | Phase 4 uses scripted replay, not real attackers |
