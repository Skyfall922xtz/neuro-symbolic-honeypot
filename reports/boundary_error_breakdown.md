# Boundary-region error breakdown (SOP claim check)

**Script:** `scripts/91_boundary_error_breakdown.py` · **Artifact:** `data/processed/boundary_error.json`
**Replay:** 253 sessions / 398 observations, frozen TEST split (Task 1.4). Reference index built
from TRAIN rows only — no leakage.

Two claims were checked against the repo. Neither had any support before this script existed.

---

## 1. Does the boundary region widen as evidence accumulates?

**No — it narrows, and the "boundary size" number people cite is not an accumulation measure.**

There are three different quantities in this repo and they are easy to conflate:

| quantity | where | what it is | direction |
|---|---|---|---|
| boundary 6,659 → 587 records | `approximations.json.beta_sweep`, `metrics_consolidated.ambiguity_boundary` | a **static variable-precision (VPRS) sweep** over the frozen 1,878-record corpus: beta 1.0 → 0.6 | a precision/coverage **knob**, not time |
| lattice 13 → 815 granules | `granules.json.levels` | **granularity levels** (coarser → finer attribute sets) | static; finer granularity = wider boundary |
| survivors 31.5 → 2.75 | this script; `SessionState` in `src/gnsr/eval/closed_loop.py` | the **session** belief: the INTERSECTION of per-observation upper approximations | **narrows**, monotonically, by construction |

Measured trajectory over the replay (mean across sessions):

| turn | mean upper approximation | mean survivors | sessions |
|---|---|---|---|
| 1 | 31.50 | 31.50 | 253 |
| 2 | 31.47 | 10.75 | 77 |
| 3 | 32.00 | 6.44 | 32 |
| 4 | 29.46 | 5.62 | 13 |
| 8+ | 33.25 | 2.75 | 4 |

The **per-command upper approximation is flat** (~30 candidates, a property of the command, not
of the session). The **session survivor set collapses** — 31.5 → 10.8 → 6.4 → 5.6 → 2.75. This is
the project's own stated accumulation rule: *"the surviving hypothesis set is the INTERSECTION of
the per-observation upper approximations … so its belief should NARROW as evidence accumulates."*

`closed_loop.json` agrees at session scale: `mean_candidate_reduction` = **6.79–6.87 candidates**
removed per session, `mean_uncertainty_reduction` = **0.72–0.75**. This script reproduces those
numbers from scratch — mean initial upper 31.50, mean final survivors **24.74**, implied reduction
**6.76** — which is how we know the two measurements agree.

> **Read `mean_final_survivors` carefully.** It averages the survivor set over all 253 sessions,
> and **176 of them (69.6%) carry a single observation**, so that mean is dominated by one-turn
> sessions sitting at ~31. The per-turn trajectory above is the better view of accumulation.

> **Caveat:** the replay sessions are short (398 observations / 253 sessions ≈ 1.6 commands each),
> so the turn-3-and-beyond rows rest on 32 → 4 sessions. The turn-1→2 drop (31.5 → 10.8, n=77) is
> the well-powered one; treat 4+ as indicative.

**Therefore: "the boundary region widens as evidence accumulates" is wrong as stated.** It is
backwards for the session quantity, and the number usually cited next to it is a static beta
sweep. If the intended claim is about *granularity*, the correct phrasing is "finer granularity
produces a wider boundary" — which is static, not accumulative.

---

## 2. Is error broken out by lower vs boundary vs upper approximation?

**It was not, in any artifact. It is now.**

Every published accuracy number is an aggregate over all records
(`metrics_consolidated.classification_full_corpus`). The nearest existing view is
`calibration.json.granular_containment.by_candidate_size` — containment by **candidate-set size**,
a proxy for boundary width, not the rough-set lower/boundary split.

Measured on the 398-observation replay, granular arm (D), closed vocabulary:

| region | n | obs share | accuracy | error rate | errors | error share | mean candidate size |
|---|---|---|---|---|---|---|---|
| **ambiguous** (boundary) | 344 | 86.4% | **0.0698** | **0.9302** | 320 | **90.4%** | 31.36 |
| **certain** (lower approximation) | 54 | 13.6% | **0.3704** | **0.6296** | 34 | **9.6%** | 30.74 |

**Boundary vs lower approximation: accuracy 0.19× (5.3× worse), error rate 1.48× higher.**

### How to state this honestly

- **The share framing is weak.** The boundary holds 86.4% of observations and 90.4% of errors —
  a +4 pp elevation over its own share. On its own, that says almost nothing, because a region
  holding 86% of the data carries ~86% of errors even at a uniform error rate.
- **The rate framing is the result.** Error rate 93.0% in the boundary vs 63.0% in the lower
  approximation (1.48×), and accuracy 7.0% vs 37.0% (0.19×).
- **"Certain" does not mean correct.** The lower approximation is 5.3× more accurate but still
  wrong **63%** of the time. Any SOP sentence implying the certain region is reliable is
  unsupported.

### Two different "certain" notions — do not conflate them

| notion | definition | value |
|---|---|---|
| per-observation verdict (`classify().verdict`) | some technique's rough membership ≥ `DEFAULT_CERTAIN` = 9/10 | **13.6%** of the replay is certain |
| VPRS granule purity (`approximations.json`) | granule purity ≥ beta, over the full corpus | **34.0%** of records are certain (639/1,878) |

They answer different questions at different granularities. This report uses the first, because
the question is about *classification error*.

---

## Provenance / reproduction

```bash
PY="C:/Users/asus/.workbuddy-ai/binaries/python/envs/default/Scripts/python.exe"
PYTHONPATH=src "$PY" scripts/91_boundary_error_breakdown.py
```

Artifact: `data/processed/boundary_error.json` (regions, candidate-size breakdown, per-turn
trajectory, and the caveat notes). No model, no network, no randomness — fully deterministic.
