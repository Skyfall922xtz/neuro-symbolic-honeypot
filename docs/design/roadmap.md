# Roadmap — Granular Neuro-Symbolic Honeypot

Authoritative spec: `Neuro-symbolic honeypot project scope.md` (Rough/Fuzzy, 4 configs).
Horizon: 10 weeks, Oct–Dec 2026. **MVD = Phase 1 + Phase 2 + scripted evaluation.**

## Phase 1 — Knowledge graph (Oct, W1–3) — ✅ COMPLETE

- [x] **1.1** Parse MITRE ATT&CK STIX 2.1 *(gate 29/29)*
- [x] **1.2** Load into Neo4j (Docker) + Cypher queries *(gate 14/14)*
- [x] **1.3** Semantic search via Ollama embeddings `bge-m3` *(gate 15/15)*
- [x] **1.4** *(NEW)* Labeled behaviour dataset from Atomic Red Team
      *(1,878 records / 344 techniques, gate 14/14)*
- [x] **1.5** *(NEW, data audit follow-up)* Complete the graph ingestion *(gate 29/29)* —
      Task 1.1 used only malware/tool→technique from the overloaded `uses` relationship.
      Now also: **group→technique 4,628**, **campaign→technique 1,146**, group/campaign→software
      1,321, **detection layer** (699 strategies, 1,758 analytics, 109 data components,
      38 data sources, 697 `detects` edges), revoked-by 157, attributed-to 26 — and the
      **18,452 procedure descriptions** covering **611 techniques** (vs 344 with Atomic tests)
- [x] **1.6** Re-embed the semantic index over procedure text *(gate 17/17)* —
      **NEGATIVE RESULT: procedure text made retrieval WORSE** (held-out top-1 20.0% → 19.0%,
      top-3 34.9% → 29.8%). Procedure prose is *narrative* ("During Operation Dream Job,
      Lazarus Group deployed…") while a honeypot query is a bare command line; definitions
      are closer to a command's intent. **Keep the Task 1.3 definition index as the retrieval
      path**; the procedure corpus is retained as a text resource (SLM context, actor
      attribution), not as an index. Index built at `data/processed/procedure_embeddings.npz`
      (4,074 entries / 611 techniques) for those other uses.
      **Bonus finding for Phase 4:** semantic retrieval (top-1 20.0%) beats the granular layer
      (top-1 12.7%) on ranking — the ablation must compare them at **matched candidate
      budgets** (semantic gets 39.4% from 5 candidates; granular gets 57.5% from ~31)
- [x] **1.7** Platform transfer *(gate: `scripts/35_eval_platform_transfer.py`)* —
      **platform weighting is NOT a lever; keep the 9-attribute set.** Two corrections to
      earlier assumptions: (1) **unix is NOT worse than Windows** — unix top-1 16% vs
      Windows 12%; (2) the "18.4% Linux ceiling" was **wrong for this engine** — it was the
      *exact-key* reachable set, but Task 3.3's fuzzy similarity already crosses platforms,
      so a unix query surfaces **229/344** techniques (237 if platform is removed entirely).
      The system stays **platform-agnostic** and evaluates on the **full corpus with
      per-platform reporting**. No new data needed.

## Phase 1 — Data foundation: COMPLETE (1.1–1.7, seven gated tasks)

## Phase 2 — Granular reasoning layer (W4–5) — ✅ COMPLETE

- [x] **2.0** Rough-Set smoke test on a 60-record subset *(gate 12/12)* —
      gamma(C,D) = 0.45, 30 classes, 1 reduct, core of 6 attributes
- [x] **2.1** Observation representation + attribute coarsening *(gate 17/17)* —
      `primary_binary` (565 values) → `binary_family` (13 families); singleton
      granules cut from 18.7% → ~0.05% of records; table at `data/processed/behavior_table.csv`
- [x] **2.2** Behavioural granules *(gate 9/9)* — multi-granularity lattice L1→L5:
      13→815 granules, mean purity 0.240→0.812; 286 ambiguous granules, of which
      **252 (88%) span multiple ATT&CK tactics**
- [x] **2.3** Rough/Fuzzy approximations + boundary *(gate 12/12)* — rough membership =
      fuzzy degree; VPRS beta-sweep (boundary 6,750 → 579 records); 33.0% certain / 67% ambiguous
- [x] **2.4** Attribute reduction *(gate 11/11)* — **negative result: reduction is not
      viable.** Classical reduct = full set; at 100 records of allowed loss the only
      epsilon-reduct is still the full set; best 8-attr subset loses 118 consistent
      records. Phase 3 should carry the full feature set.

## Phase 3 — Neuro-symbolic reasoning engine (W6–7)

- [x] **3.1** Log parser *(gate 13/13)* — JSONL sessions → observations → the same 9
      coarsened attributes the decision table uses; synthetic sessions from Atomic Red Team
- [x] **3.2** `Reasoner` interface + `StubReasoner` + `LlamaServerReasoner` *(gate 19/19)* —
      SLM is **Ternary-Bonsai-2-27B-PTQ1_0** served by `bin/llama-server.exe` at
      `http://127.0.0.1:8080`. The client only **connects**; it never launches the server.
      `max_tokens >= 16384` (model quirk: reasoning counts against the output budget)
- [x] **3.3** Granular + KG reasoning *(gate 20/20)* — `src/gnsr/reasoning/granular_engine.py`.
      Exact indiscernibility replaced by **weighted attribute agreement** (weights = Task 2.4
      drop-one significance) and membership = fuzzy-rough **possibility** (max-product
      composition). Singleton granules excluded from the evidence pool (they are pure by
      definition — the Task 2.1 memorisation trap). KG attaches tactics / mitigations /
      parent technique. Held-out (train-only reference): top-1 12.7%, top-3 21.6%,
      **true TTP in candidate set 57.5%** vs a 9.1% same-size random baseline
- [x] **3.4** Adaptive response generation *(gate 31/31)* — `src/gnsr/honeypot/response.py`.
      Explicit **explore / exploit** split: uncertain verdict → maximise expected information
      gain over the granular candidate distribution (the response is chosen to *reduce*
      uncertainty); certain verdict → maximise `engagement × consistency` with the confirmed
      technique. 9-action deception catalogue, deterministic `PolicyPlanner` (also the ablation
      baseline) + constrained `SLMPlanner`. Every policy carries a defender-facing intelligence
      product (techniques / tactics / mitigations). **Scoring exploit mode on engagement alone
      was a bug** — `stall` won every time; consistency weighting fixes it.

## Phase 3 — COMPLETE (3.1, 3.2, 3.3, 3.4 all gated)

## Phase 4 — Evaluation (W8–10)

- [x] **4.0** **Foundation audit + harness hardening** *(gate 37/37)* —
      `scripts/38_audit_foundation.py`, `reports/foundation_audit.md`. Audited the ground
      the ablation stands on and closed **four gaps**, three of which would have made the
      comparison *unsound* rather than merely incomplete:
      **(G1)** containment was measured at each arm's **native** candidate-set size
      (granular ~31 vs semantic 5) — i.e. comparing budgets, not methods; the harness now
      scores every arm at **matched budgets** `K ∈ {1,3,5,10,20,50}`.
      **(G2)** the granular reference is train-only (**344** labels) while the semantic
      index spans all **697** active techniques (**353** train-absent) — arms were being
      scored on different decision problems; added `restrict()` + `label_space`, applied
      centrally in the harness, open and closed conditions both reported.
      **(G3)** the scope's "+KG" arm **did not exist** — the KG could annotate a verdict but
      never change the ranking, so `GranularConfig` was a clone of the KG-free arm; added
      `rerank_with_kg` (bounded symbolic tactic-consistency re-rank) and split the arms
      honestly (`D` = KG annotates only; `RF+KG` = symbolic re-rank).
      **(G4)** doc drift (closed-loop is Task 4.4, not 4.2) + the semantic arm re-embedded
      every command per call; added a batched `warm()` hook and now report
      `embed_ms_per_obs` / `mean_latency_with_embed_ms` **separately** so the cost is not
      hidden. Verified: split reproducible from seed 42, **0 orphan test techniques**,
      reference built from train only, sessions rebuild byte-for-byte, harness deterministic.
- [x] **4.1** Deterministic replay harness *(gate 21/21)* — `src/gnsr/eval/replay.py`.
      253 scripted sessions / 398 observations from the frozen TEST split.
      `SystemConfig` abstraction so every ablation arm runs over identical input.
      **Bug caught by the gate:** the saved session artifact dropped the feature vectors,
      so a reloaded session could not be classified and the harness silently returned
      **zero** predictions instead of failing loudly. Fixed + regression test.
- [x] **4.2** Static/dumb baseline — `MajorityConfig` (always the most frequent train
      technique). Measured floor: **top-1 2.0%**, containment 2.0%, 1 TTP/session.
- [ ] **4.3** Ablation A/S/D/RF+KG/FULL — must compare at **matched candidate budgets**.
      **The foundation smoke already overturns the Phase-2/3 headline:** at every matched
      budget semantic retrieval beats the granular layer (@5: **43.5% closed** vs **26.6%**;
      the granular layer's 55.5% containment is only reachable at budget ~31–50). So
      granular reasoning's contribution must be argued on **what it represents** — explicit
      certain/possible/ambiguous structure and boundary regions — **not** on a containment
      number an embedding index beats at equal budget. The symbolic re-rank is
      neutral-to-negative (top-1 10.8% vs 11.1%), consistent with Task 2.2's finding that
      **88% of ambiguous granules span multiple tactics**. SLM arms remain constrained by
      the measured ~432 s/command: 4.3 must subsample or run them offline and say so.
- [ ] **4.4** Closed-loop driver — **required to test the word "adaptive"**. Replay is an
      OPEN loop: the response never changes what the attacker does next, so dwell time and
      engagement are only measurable as *intent*. A deterministic attacker policy that
      reacts to the response makes the adaptive claim testable while staying reproducible.
- [ ] **4.5** Metrics: accuracy, precision, recall, F1, ambiguity/boundary coverage, dwell
      time, intelligence yield, TTPs/session, latency, overhead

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
| 2026-10-09 | **All ablation arms are scored at MATCHED candidate budgets** (`K ∈ {1,3,5,10,20,50}`); native-set containment is kept but is not a cross-arm headline |
| 2026-10-09 | **All ablation arms are scored under both open and closed label spaces** (closed = the 344 train techniques); the semantic index's 697-label span is not allowed to inflate its result |
| 2026-10-09 | The symbolic layer's role is the **bounded tactic-consistency re-rank**; it is a switch, and the foundation smoke says it is neutral-to-negative — granular reasoning must be argued on representation, not containment |
| 2026-10-09 | The SLM arms cannot sweep 398 observations inside a gate (~432 s/command); Task 4.3 subsamples or runs them offline and documents the protocol |
