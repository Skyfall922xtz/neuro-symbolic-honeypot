## Chapter 14 — The honest ledger: what stands, what was withdrawn, what is open

### Claims that stand (each one gated)

| claim | evidence |
|---|---|
| The adaptive controller beats static and stalling decoys on dwell | 5.57 vs 3.17 (static) / 3.00 (stall) turns, closed loop, 12 sensitivity settings; +2.40 turns |
| The adaptive controller reaches high-impact deception where fixed policies cannot | 0.0% fixed/stall → 27.3% adaptive (40.3% under tactic coherence) |
| The same engine inside a real SSH honeypot adapts where stock Cowrie cannot | Cowrie 0% vs GNSR 60% context-adaptation on the same server; Cowrie 100%/0% determinism/adaptation on its own |
| The granular layer can be calibrated — the first positive result for it | consensus aggregation ECE 0.022 vs possibility 0.632; bootstrap intervals disjoint |
| The surface resists fingerprinting | resistance 1.000; 0 of 43 probes (36 command + 5 transport + 2 families) over both responders, live-validated |
| The renderer preserves the decision and fails safe | Δ = 0.0 dwell over 253 sessions; every failure mode falls back to canned |
| The field's proposed objective is implemented | information-gain planner with coherence constraint; the 2025/2026 SoKs propose it as future work |
| The measurement apparatus itself works in both directions | every gate carries a control it must still catch; instruments measured on known answers |

### Claims withdrawn (and why — the record is the contribution)

| withdrawn claim | what happened |
|---|---|
| "The controller reaches 71% of the oracle ceiling" | the oracle was handed the same observable field the honeypot reads, and the catalogue has one action per family — "coherent with observed" and "coherent with true" were the same computation. Under the non-circular **tactic** criterion the oracle becomes a real ceiling (7.84 vs adaptive 4.52 — adaptive at 58%), which is the honest framing |
| "The surface is frozen; all further work is thesis work" | objective-driven engagement found 16 findings (5 critical) after the freeze declaration. A freeze is a claim about the briefs that were run |
| "The adaptive layer is dormant" (an attacker's verdict) | the engine's log: 205/205 decisions, six actions, posture escalated benign→malicious. The genuine gap is under-expression, a different finding |
| "Fidelity effect is below instrument resolution; collect ~15× more data" | the instrument had sensitivity 0.10 on known fabrications — the readings were of a near-constant. The comparison must be re-run with a calibrated judge |
| "Consensus is also better at top-1" | the bootstrap intervals overlap; the report now claims only the calibration difference |

### Open questions, stated as questions

1. **Expression.** The selection half of under-expression is fixed (4% → 9% divergence);
   letting the decision change the reply to the eliciting command — the dominant term — is a
   deception-design trade (visibility vs fidelity risk), recorded, not yet made. Round 5
   measures whether the current expression is *observable at all*.
2. **The timing channel is open and measured.** The static surface answers a whole-tree
   `find /` in 7.6 µs (its syscalls cannot cost that little), and the adaptive engine's
   latency is unrelated to the command's implied I/O (`cat /usr/bin/bash` costs the same as
   `whoami`). Jitter was deliberately *not* implemented: it makes the surface slower without
   making it right. A residual with a number beats a fix that hides one.
3. **The semantic channel is closed.** With retrieval frozen at ~20% top-1 and the fusion
   measured, the classification quality question has an answer; richer per-command evidence
   (syscalls, process lineage — the parked telemetry work) is what would move it.
4. **The fidelity channel is calibrated but unrun.** Canned-vs-rendered awaits a calibrated
   judge (`OLLAMA_JUDGE_MODEL=...`); the earlier reading is void.
5. **The joint attacker/defender run (the capstone).** The wire exists (`StdioAttacker`,
   JSON over stdio, a novel command is classified rather than dropped); Project 3's agent is
   the only thing missing. The first joint result measures *fidelity*, not reasoning — a
   legitimate finding, and known in advance.
6. **Uncertainty calibration on the live path.** The live path now reports the consensus as
   its confidence; whether that survives contact with real sessions is measurable and
   unmeasured.

### The research question, stated honestly

*The field optimised response generation and neglected inference; can a deterministic,
explainable, ATT&CK-grounded inference layer with an information-gain objective hold an
adversary measurably longer than static decoys — and what does that advantage survive?*
Today's answers: yes, against a scripted attacker, on a surface that resists
fingerprinting 1.000; the oracle ceiling is not a ceiling; the semantic channel is closed;
the timing channel is open and measured; and whether the adaptation is *visible to the
attacker* is exactly what Round 5 is for.

## Chapter 15 — Reference

### Glossary: AI term → systems translation

| AI term | what it is | closest systems idea |
|---|---|---|
| embedding | text → fixed-length vector, trained | a distance-preserving hash |
| cosine similarity | dot product of normalised vectors | correlation |
| neural network layer | matrix multiply + nonlinearity | a pipeline stage |
| training / weights | offline gradient descent on data | compiling a derived artifact |
| inference | running the frozen function | executing the binary |
| backpropagation | reverse-mode autodiff of the loss | backward sensitivity analysis |
| token | integer id for a text piece | varint-encoded symbol |
| tokeniser | text → ids | a stateful encoder |
| KV cache | cached key/value states of the prefix | write-back cache |
| context window | max cached tokens | the process's working set |
| quantization (Q4_K_M) | ~4.5-bit weights with corrections | lossy compression with error feedback |
| `num_predict` | max tokens to emit | an output buffer size |
| temperature | sampling randomness | a PRNG bias knob |
| chain-of-thought / `thinking` | the model's scratch tokens, returned in their own field | a log stream that must be drained |
| RL policy | state → action mapping | a scheduler policy |
| reward | delayed scalar feedback | a load-shedding signal |
| RLHF | policy-gradient tune on preference labels | autotuning on benchmark scores |
| calibration / ECE | confidence matches accuracy | making a heuristic's self-report auditable |
| information gain (entropy reduction) | expected shrink of the uncertainty set | variance reduction in an estimate |

### The codebase map

| path | subsystem |
|---|---|
| `src/gnsr/kg/` | ATT&CK parser, Neo4j graph build + 7 named Cypher queries, bge-m3 semantic index |
| `src/gnsr/dataset/` | Atomic Red Team → 1,878 labelled records; frozen seed-42 split |
| `src/gnsr/granular/` | rough/fuzzy core: information tables, granules, approximations, possibility and consensus |
| `src/gnsr/reasoning/` | the `Reasoner` seam (Ollama reasoner, SLM arm opt-in) + granular engine fusion |
| `src/gnsr/honeypot/live_session.py` | the virtual host: command table, FS overlay, clock, surface render(command, action, …) |
| `src/gnsr/honeypot/response.py` | the planner: explore/exploit, information gain, coherence constraint, action catalogue |
| `src/gnsr/honeypot/renderer.py` | the Filter/Router + LLM renderer (canned fallback on every failure) |
| `src/gnsr/honeypot/temporal.py` | recency-decayed session belief + phase tracking |
| `src/gnsr/honeypot/disposition.py` | session posture (benign/suspicious/malicious), cumulative, worst-thing-seen |
| `src/gnsr/honeypot/ssh_server.py`, `dashboard.*` | transport + operator dashboard (loopback, SSE) |
| `src/gnsr/eval/` | detectability (43 probes), deception metrics, calibration study, closed loop, timing |
| `agents/llm_reader.py` | the calibrated adversary/judge harness (judge as separate role/wire/knob) |
| `deploy/demo/` | engagement briefs (rounds 1–5), the session driver, paste-ready batteries |
| `scripts/` | gates 01–85 + builders, diagnostics, reprodusibility harnesses |

### The numbers, in one place

| number | value | gate |
|---|---|---|
| active techniques / graph | 697 / 1,813 nodes · 14,157 rels | 29/29, 14/14 |
| dataset | 1,878 records · 344 techniques · 1462/416 seed 42 | 14/14 |
| granules | 13 → 815 · purity 0.240 → 0.812 · γ = 0.45 (smoke) | 17/17, 9/9 |
| boundary | 67% ambiguous · 88% of ambiguous granules multi-tactic | 12/12 |
| granular top-1 / candidate-set | 12.7% / 57.5% (vs 9.1% random) | 20/20 |
| fused top-1 / calibration | 24.3% / ECE 0.022 (consensus) | 36/36 |
| dwell (tactic) | adaptive 4.52 · static 3.67 · stall 3.00 · oracle 7.84 | 38/38 |
| deception persistence | 0% → 27.3% (40.3% tactic) | 43/43 |
| fingerprinting resistance | 1.000 · 0 of 43 probes | 47/30/40/64/76/33/71 |
| renderer latency | ~65–685 ms warm · DoS-budgeted · rate-capped | 19/19 |
| generative coverage | 72.4% → 98.0% advertised binaries | 75-verify |
| judge sensitivity | local 3B 0.10 (recorded weakness) · cloud 0.90–0.95 | 20/23 |
| suite / gates | 754 tests · 13/13 gates | — |

### Where to look next

- The spec (`Neuro-symbolic honeypot project scope.md`) and `docs/design/roadmap.md` — the
  authoritative decision log, including every withdrawal above.
- `reports/` — one generated report per task, prose regenerated from the payload so it
  cannot drift from the numbers.
- The 2026 landscape: Bridges et al. (arXiv:2510.25939), Nyamwaya et al. (*CSR* 63(A)),
  Honeyval (arXiv:2605.29963), the IJNSA telemetry-metrics paper — all positioned in the
  OpenViking research notes.
- The open work, in order: the fidelity re-run with a calibrated judge; the expression half
  of under-expression; the telemetry attributes parked on `wip/task-4.12`; the joint
  Project 2/3 run over the stdio wire; and the packaging the field says does not exist.

---

*Prepared from the project's own record — gates, reports, and the decision log. Every number
in this book can be re-derived or the gates fail. Questions this book cannot answer from
evidence are marked open, and the open ones are the research.*
