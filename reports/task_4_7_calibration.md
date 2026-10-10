# Task 4.7 — Uncertainty calibration

Frozen **TEST** split (n = 416), granules built from TRAIN only, closed vocabulary of **344** techniques.

## Why accuracy is the wrong instrument

Every prior Phase 4 metric scores a *point* classifier, and on those the rough/fuzzy
granular layer loses to semantic retrieval (Task 4.3). But the project's claim is about
**representing uncertainty**, so the question is whether the stated confidence means
anything — and a method can be less accurate yet better calibrated.

## Headline comparison

| signal | top-1 | mean conf | ECE ↓ | MCE ↓ | Brier ↓ | AURC ↓ | sel. acc @20% | sel. acc @50% |
|---|---|---|---|---|---|---|---|---|
| granular | 0.127 | 0.760 | 0.632 | 0.805 | 0.518 | 0.804 | 0.241 | 0.135 |
| granular_consensus | 0.147 | 0.136 | 0.022 | 0.251 | 0.115 | 0.737 | 0.349 | 0.197 |
| semantic_technique | 0.221 | 0.571 | 0.354 | 0.481 | 0.285 | 0.658 | 0.398 | 0.312 |
| semantic_procedure | 0.202 | 0.607 | 0.406 | 0.460 | 0.319 | 0.699 | 0.313 | 0.264 |
| fused | 0.243 | 0.594 | 0.352 | 0.375 | 0.292 | 0.635 | 0.361 | 0.322 |

Lower is better for ECE, MCE, Brier and AURC. `sel. acc @K` is top-1 accuracy over the
most confident K fraction — the operationally relevant number for a honeypot that can
abstain on an `ambiguous` verdict.

## What this shows

**1. The max-product possibility is not a probability.** The granular layer states a mean
confidence of 0.760 while being right 0.127 of the time: ECE 0.632, i.e. overconfident
 by roughly 0.63. This is expected by construction — a fuzzy-rough
*possibility* is an optimistic upper bound on belief (Π(A) ≥ P(A)), so reporting it as a
confidence is a category error, and the measurement confirms it rather than assuming it.

**2. The aggregation choice matters more than anything else measured.** The same layer,
over the same granules, produces a far better confidence when the neighbourhood is
combined as a similarity-weighted consensus rather than a max-product possibility:
ECE 0.022 vs 0.632 (28× better), Brier 0.115 vs 0.518, and it is *also* slightly
better at top-1 (0.147 vs 0.127). Task 3.3 chose
max-product for ranking on the argument that averaging spreads the mass thin; that
argument holds for *ranking* but the consensus is the better *confidence*.

**3. The consensus confidence is informative, not degenerate.** 87% of the
mass sits below 0.2, so part of the low ECE comes from proximity to the base rate — but
the bins separate: the lowest bin is 0.072 accurate at 0.086 stated confidence, the highest is 0.579 at 0.328. The
risk-coverage curve below is the non-degenerate evidence.

**4. Calibration and discrimination are different, and the arms trade them off.** The
consensus is best calibrated but discriminates worse (AURC 0.737); the
semantic cosine discriminates better (AURC 0.658) but is miscalibrated
(ECE 0.354). The fusion is the best *ranker* (top-1 0.243, AURC 0.635, sel@50% 0.322) while inheriting the semantic
arm's miscalibration, because it fuses the *possibility* rather than the consensus.

**Actionable:** the live path currently fuses the *possibility* — the right choice for
ranking — and then reports its top membership as the confidence, which this study shows
is overconfident by roughly 0.63. Reporting the *consensus* as the confidence instead is a
small change worth testing; it is the only signal here that is usable as a probability.

## Reliability (granular possibility)

| confidence bin | n | mean confidence | accuracy | gap |
|---|---|---|---|---|
| 0.3-0.4 | 1 | 0.377 | 0.000 | +0.377 |
| 0.4-0.5 | 20 | 0.452 | 0.000 | +0.452 |
| 0.5-0.6 | 41 | 0.545 | 0.122 | +0.423 |
| 0.6-0.7 | 66 | 0.663 | 0.167 | +0.496 |
| 0.7-0.8 | 112 | 0.757 | 0.098 | +0.659 |
| 0.8-0.9 | 122 | 0.855 | 0.049 | +0.805 |
| 0.9-1.0 | 54 | 0.954 | 0.370 | +0.584 |

A positive gap means **overconfident**. Every populated bin is overconfident.

## Reliability (granular consensus)

| confidence bin | n | mean confidence | accuracy | gap |
|---|---|---|---|---|
| 0.0-0.1 | 139 | 0.086 | 0.072 | +0.014 |
| 0.1-0.2 | 222 | 0.132 | 0.131 | +0.002 |
| 0.2-0.3 | 36 | 0.246 | 0.306 | -0.060 |
| 0.3-0.4 | 19 | 0.328 | 0.579 | -0.251 |

## Risk–coverage (granular consensus)

| coverage | n | accuracy | risk |
|---|---|---|---|
| 0.10 | 42 | 0.429 | 0.571 |
| 0.20 | 83 | 0.349 | 0.651 |
| 0.30 | 125 | 0.272 | 0.728 |
| 0.40 | 166 | 0.235 | 0.765 |
| 0.50 | 208 | 0.197 | 0.803 |
| 0.60 | 250 | 0.188 | 0.812 |
| 0.70 | 291 | 0.179 | 0.821 |
| 0.80 | 333 | 0.162 | 0.838 |
| 0.90 | 374 | 0.150 | 0.850 |
| 1.00 | 416 | 0.147 | 0.853 |

## Does a wider boundary predict losing the answer?

Overall containment of the true technique in the granular candidate set: **0.575**.

| candidate set size | n | containment |
|---|---|---|
| 8 | 1 | 0.000 |
| 12 | 1 | 0.000 |
| 14 | 2 | 0.000 |
| 15 | 4 | 0.750 |
| 16 | 2 | 0.500 |
| 17 | 5 | 0.800 |
| 18 | 5 | 0.400 |
| 19 | 6 | 0.333 |
| 20 | 6 | 0.167 |
| 21 | 10 | 0.800 |
| 22 | 14 | 0.643 |
| 23 | 16 | 0.750 |
| 24 | 26 | 0.538 |
| 25 | 13 | 0.615 |
| 26 | 16 | 0.688 |
| 27 | 31 | 0.774 |
| 28 | 22 | 0.500 |
| 29 | 18 | 0.556 |
| 30 | 8 | 0.500 |
| 31 | 19 | 0.684 |
| 32 | 23 | 0.522 |
| 33 | 25 | 0.440 |
| 34 | 18 | 0.333 |
| 35 | 12 | 0.417 |
| 36 | 14 | 0.571 |
| 37 | 16 | 0.500 |
| 38 | 3 | 1.000 |
| 39 | 6 | 0.167 |
| 40 | 6 | 0.333 |
| 41 | 5 | 0.800 |
| 42 | 4 | 0.500 |
| 43 | 3 | 0.000 |
| 44 | 5 | 0.800 |
| 45 | 5 | 0.600 |
| 46 | 14 | 0.643 |
| 47 | 13 | 0.692 |
| 48 | 8 | 0.875 |
| 49 | 6 | 0.500 |
| 50 | 5 | 1.000 |

The candidate set is derived from the observation, so containment should *rise* with its
size if the width is meaningful and stay flat if it is decorative.

## Notes

- Memberships are exact `Fraction`s internally; floats appear only in this report.
- `semantic_technique` matches the Task 4.3 "S" arm; `semantic_procedure` matches the
  live path (Task 4.6), which uses the richer procedure index.
- `fused` reproduces the live path's fusion at the same weight (granular = 0.333).
- A single frozen split and a single seed: these are point estimates without confidence
  intervals, so differences below a few points should not be read as settled.
