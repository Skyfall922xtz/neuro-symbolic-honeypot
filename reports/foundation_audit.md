# Foundation Audit — Task 4.0

Generated: 2026-10-09 · Gate: `scripts/38_audit_foundation.py` (**37/37**)
Base commit audited: `66bb2c6` · Tests: **235 → 251** · Gates: **16 → 17**
(16 `*_verify_task_*` phase gates + this audit)

## Verdict

**The base is fit for the Task 4.3 ablation — after four gaps were closed.** The
foundation was structurally sound (deterministic, leak-free, reproducible), but three of
the gaps would have made the ablation's headline comparison *unsound* rather than merely
incomplete. They were found by auditing, not by a failing run, which is the point: an
ablation inherits every flaw in the ground it stands on, and a comparison that is not
controlled does not report a smaller effect — it reports the wrong one.

## 1. What was verified

| area | check | result |
|---|---|---|
| config | ATT&CK release pinned | `19.2` |
| artifacts | 6 core artifacts present and non-empty | pass |
| split | row count frozen | 1,878 = 1,462 train + 416 test |
| split | **no orphan test technique** | 253 test techniques, 0 without a train example |
| split | no record on both sides | 0 shared |
| split | reproducible from seed 42 | 0 mismatches |
| leakage | reference built from TRAIN rows only | 1,462 rows, 700 granules |
| leakage | reference labels ⊆ TRAIN labels | 344 labels |
| determinism | sessions rebuild byte-for-byte | 253 sessions |
| determinism | harness metrics stable across runs | identical (non-timing) |

The split result is the one that matters most: **every technique the system is asked to
name on the test side has at least one training example.** If that were false, the
granular layer would be structurally incapable of answering some test items and the
containment number would be capped by a data accident rather than by method quality.

## 2. Gaps found and closed

### G1 — No matched-budget comparison *(would have invalidated the headline)*

`containment` was measured against each arm's **native** candidate set: the granular arm
emits ~31 candidates, semantic retrieval emits 5. The roadmap's Phase-4 framing
("granular 57.5% vs semantic 39.4%") was therefore comparing **candidate-set sizes**, not
methods. Fixed: `run_harness` now also scores every arm as **containment@K on its ordered
hypothesis list**, for `K ∈ {1, 3, 5, 10, 20, 50}` (`DEFAULT_BUDGETS`). The native
`containment` is kept because the Task 4.1 gate pins it.

### G2 — Asymmetric label space *(would have flattered one arm)*

The granular reference is built from the train split and can only ever name the **344**
techniques present there. The semantic index spans all **697** active ATT&CK techniques —
**353** of which never appear in train. The two arms were being scored on different
decision problems. Fixed: `restrict()` + the `label_space` argument confine every arm to
the same vocabulary, applied **centrally in the harness** so no arm can filter differently.
Both conditions are now runnable; report both.

### G3 — The "+KG" arm did not exist *(the scope's central comparison was empty)*

`GranularConfig` was named "Rough-Fuzzy + KG" but the KG could only **annotate** a verdict
(tactics, mitigations, parent) — it could not change which technique won. The scope's
"Rough/Fuzzy + KG" arm was therefore a byte-for-byte clone of the KG-free arm. Fixed: added
`rerank_with_kg` — a **bounded** symbolic tactic-consistency re-rank
(`mu * (1 + lam * agree)`) — and split the arms honestly:

- `GranularConfig` → `"D: rough-fuzzy granular (KG annotates only)"`
- `GranularKGConfig` → `"RF+KG: rough-fuzzy + symbolic tactic re-rank"`

The re-rank is deliberately bounded so a missing symbolic edge cannot silently promote an
arbitrary technique, and unmapped candidates keep their raw score.

### G4 — Doc drift and a hidden cost

`replay.py` and the Task 4.1 report said the closed-loop driver was "Task 4.2"; the
roadmap (correctly) says **4.4**. Corrected. Separately, the semantic arm re-embedded
every command from scratch on every call — including re-doing all of it for the closed
condition. Added a `warm()` hook (batched, deduped) and, because that would have *hidden*
the real per-command cost, the harness now reports `embed_ms_per_obs` and
`mean_latency_with_embed_ms` separately instead of folding it in silently.

## 3. The finding this produced

With budgets held constant, the picture changes materially (foundation smoke, all arms,
398 observations):

| arm | @1 | @3 | @5 | @10 | @20 | @50 | top-1 |
|---|---|---|---|---|---|---|---|
| A: static (majority) | 0.020 | 0.060 | 0.095 | 0.158 | 0.241 | 0.422 | 0.020 |
| D: rough-fuzzy granular | 0.111 | 0.204 | 0.266 | 0.327 | 0.452 | 0.555 | 0.111 |
| RF+KG: + symbolic re-rank | 0.108 | 0.204 | 0.264 | 0.329 | 0.457 | 0.555 | 0.108 |
| S: semantic (open vocab) | 0.209 | 0.359 | 0.405 | 0.477 | 0.545 | 0.676 | 0.209 |
| S: semantic (closed vocab) | 0.231 | 0.377 | 0.435 | 0.495 | 0.593 | 0.734 | 0.231 |

Two results, both of which the project has to live with:

1. **Semantic retrieval beats the granular layer at *every* matched budget.** At @5:
   40.5% (open) / 43.5% (closed) vs 26.6%. The granular layer's 55.5% containment is only
   reachable at a budget of ~31–50. The Phase-2/3 story that granular reasoning "wins" on
   containment was an artefact of unequal budgets. Granular reasoning's case must now rest
   on *what it represents* (explicit certain / possible / ambiguous structure, boundary
   regions, the uncertainty a retrieval score cannot express) — **not** on a containment
   number that a 697-way embedding index beats at equal budget.
2. **The symbolic re-rank is neutral-to-slightly-negative** (top-1 10.8% vs 11.1%; @20
   45.7% vs 45.2%). This is consistent with Task 2.2's measured result that **88% of
   ambiguous granules span multiple tactics** — the tactic signal is weak by construction,
   so there is little for the symbolic layer to exploit. Recorded as a likely negative
   result; Task 4.3 will confirm it over the full metric set.

Closed vocabulary *helps* semantic (20.9% → 23.1% top-1), which confirms the label-space
asymmetry was real and that G2 needed closing.

## 4. What this means for Task 4.3

The ablation is now runnable as a controlled experiment. The arms are:

| arm | config | what it isolates |
|---|---|---|
| A | `MajorityConfig` | floor |
| S | `SemanticConfig` | embedding retrieval alone |
| D | `GranularConfig` | rough/fuzzy granular alone |
| RF+KG | `GranularKGConfig` | + symbolic tactic re-rank |
| FULL | granular + KG + SLM | + language-model reasoning |

Every arm is scored on identical sessions, at identical budgets, under both the open and
closed label-space conditions, with the SLM's cost reported honestly. The **SLM arms
remain constrained**: the measured generation rate (~4 tok/s, ~432 s per command) makes a
398-observation SLM sweep infeasible inside a gate, so Task 4.3 must either subsample or
run the SLM arm offline — that decision is deferred to 4.3 and will be documented there,
not hidden.

## 5. Reproduction

```bash
python scripts/38_audit_foundation.py     # 37/37 foundation checks
python -m pytest tests/ -q                # 251 tests
python scripts/37_verify_task_4_1.py      # 21/21, harness evidence unchanged
```
