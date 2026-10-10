# Task 4.4 — Closed-loop evaluation

The Task 4.1 replay is an **open loop**: the response never changes what the attacker does next, so dwell time and engagement were only ever measurable as *intent*. Here a deterministic attacker **reacts** to the response, so the response has consequences.

**Mechanism.** After each turn the attacker updates a suspicion score on *coherence* — whether the honeypot's action targets the behaviour the attacker is ACTUALLY exhibiting. Repeating the same action also raises suspicion, because a real system varies its output. The attacker abandons at suspicion ≥ 1.0. Everything is deterministic — no RNG — so a difference between controllers is attributable to the controller.

**What changed.** The original harness scored coherence against the attacker's observable behavioural family (`binary_family`). That field is a pure function of the command text, so the honeypot can read it directly and the criterion is satisfiable **without classifying anything** — the "oracle" was therefore not an upper bound but the same computation. Both criteria are now run and reported side by side.

Every controller runs the **same classifier** and differs only in how the action is chosen, so a dwell-time difference is attributable to the **response policy** rather than to the classifier. That is what makes the tactic-coherence gap a measurement of classification error rather than a restatement of it.

## Coherence criteria

- **`family`** — the response must match the attacker's observable behavioural family. Circular: it measures whether a policy uses a signal it already has. Kept because the earlier numbers were produced under it.

- **`tactic`** — the response must match the family implied by the **true technique's ATT&CK tactic**. The controller has to serve the objective it *inferred*, so a correct classification is what produces a coherent response. This is the mode in which classification accuracy is causal, which is what the harness claims to measure.

## Results — family coherence (circular)

| controller | dwell time (turns) | attacker completed its objective | attacker abandoned early | responses coherent with true behaviour | final attacker suspicion | candidate-set narrowing (TTPs) | surviving candidates at end | intelligence yield (distinct TTPs) |
|---|---|---|---|---|---|---|---|---|
| fixed stall | 3.00 | 0.0% | 100.0% | 0.0% | 1.220 | 6.79 | 24.7 | 1.34 |
| granular adaptive | 5.57 | 41.5% | 58.5% | 46.5% | 0.699 | 6.87 | 24.6 | 1.41 |
| oracle (upper bound) | 5.58 | 42.3% | 57.7% | 47.4% | 0.692 | 6.87 | 24.6 | 1.41 |
| static (expose_system_inventory) | 3.17 | 2.0% | 98.0% | 3.2% | 1.198 | 6.80 | 24.7 | 1.35 |

## What this shows — family coherence

- the adaptive controller changes dwell time by **+2.40 turns** and intelligence yield by **+0.06 TTPs** versus the static honeypot
- it abandons on 58.5% of sessions vs 98.0% for static
- the oracle reaches 5.58 turns against the adaptive controller's 5.57 (**100%**). Under this criterion that is **not a ceiling** — the oracle is handed the same observable field the honeypot reads, and the catalogue has one action per family, so both compute the same thing. Read this row as a control, not as headroom.

## Results — tactic coherence (measures inference)

| controller | dwell time (turns) | attacker completed its objective | attacker abandoned early | responses coherent with true behaviour | final attacker suspicion | candidate-set narrowing (TTPs) | surviving candidates at end | intelligence yield (distinct TTPs) |
|---|---|---|---|---|---|---|---|---|
| fixed stall | 3.00 | 0.0% | 100.0% | 0.0% | 1.220 | 6.79 | 24.7 | 1.34 |
| granular adaptive | 4.52 | 21.7% | 78.3% | 25.9% | 0.926 | 6.85 | 24.6 | 1.38 |
| oracle (upper bound) | 7.84 | 96.8% | 3.2% | 96.8% | 0.039 | 6.87 | 24.6 | 1.45 |
| static (expose_system_inventory) | 3.67 | 13.4% | 86.6% | 13.4% | 1.056 | 6.81 | 24.7 | 1.37 |

## What this shows — tactic coherence

- the adaptive controller changes dwell time by **+0.85 turns** and intelligence yield by **+0.01 TTPs** versus the static honeypot
- it abandons on 78.3% of sessions vs 86.6% for static
- the oracle reaches 7.84 turns against the adaptive controller's 4.52 (**58%**), a real gap of **3.32 turns** that is attributable to classification error: the oracle is handed the true technique's objective, the controller has to infer it.

The adaptive controller keeps an attacker for **5.57 turns under family coherence and 4.52 under tactic coherence**. The drop is the cost of having to infer the objective instead of reading it: under the circular criterion every correct *lookup* produces a coherent reply, while under the meaningful one only a correct *classification* does.

## Robustness — family coherence

The repeat penalty is the term that could be accused of rigging the comparison in the adaptive arm's favour, so the sweep includes `repeat=0.0` (switched off entirely).

| setting | fixed stall | granular adaptive | oracle (upper bound) | static (expose_system_inventory) | adaptive > static |
|---|---|---|---|---|---|
| repeat=0.0,rise=0.2 | 5.00 | 6.67 | 6.70 | 5.16 | yes |
| repeat=0.0,rise=0.34 | 3.00 | 5.61 | 5.65 | 3.21 | yes |
| repeat=0.0,rise=0.5 | 2.00 | 4.84 | 4.89 | 2.21 | yes |
| repeat=0.05,rise=0.2 | 5.00 | 6.67 | 6.69 | 5.14 | yes |
| repeat=0.05,rise=0.34 | 3.00 | 5.60 | 5.63 | 3.19 | yes |
| repeat=0.05,rise=0.5 | 2.00 | 4.82 | 4.87 | 2.19 | yes |
| repeat=0.1,rise=0.2 | 4.00 | 6.26 | 6.26 | 4.17 | yes |
| repeat=0.1,rise=0.34 | 3.00 | 5.57 | 5.58 | 3.17 | yes |
| repeat=0.1,rise=0.5 | 2.00 | 4.82 | 4.87 | 2.16 | yes |
| repeat=0.2,rise=0.2 | 3.00 | 5.79 | 5.67 | 3.17 | yes |
| repeat=0.2,rise=0.34 | 3.00 | 5.54 | 5.55 | 3.12 | yes |
| repeat=0.2,rise=0.5 | 2.00 | 4.81 | 4.86 | 2.15 | yes |

## Robustness — tactic coherence

The repeat penalty is the term that could be accused of rigging the comparison in the adaptive arm's favour, so the sweep includes `repeat=0.0` (switched off entirely).

| setting | fixed stall | granular adaptive | oracle (upper bound) | static (expose_system_inventory) | adaptive > static |
|---|---|---|---|---|---|
| repeat=0.0,rise=0.2 | 5.00 | 6.00 | 7.91 | 5.40 | yes |
| repeat=0.0,rise=0.34 | 3.00 | 4.53 | 7.84 | 3.67 | yes |
| repeat=0.0,rise=0.5 | 2.00 | 3.60 | 7.81 | 2.81 | yes |
| repeat=0.05,rise=0.2 | 5.00 | 6.00 | 7.91 | 5.40 | yes |
| repeat=0.05,rise=0.34 | 3.00 | 4.53 | 7.84 | 3.67 | yes |
| repeat=0.05,rise=0.5 | 2.00 | 3.60 | 7.81 | 2.81 | yes |
| repeat=0.1,rise=0.2 | 4.00 | 5.43 | 7.87 | 4.54 | yes |
| repeat=0.1,rise=0.34 | 3.00 | 4.52 | 7.84 | 3.67 | yes |
| repeat=0.1,rise=0.5 | 2.00 | 3.60 | 7.81 | 2.81 | yes |
| repeat=0.2,rise=0.2 | 3.00 | 4.80 | 7.84 | 3.67 | yes |
| repeat=0.2,rise=0.34 | 3.00 | 4.51 | 7.84 | 3.67 | yes |
| repeat=0.2,rise=0.5 | 2.00 | 3.57 | 7.81 | 2.81 | yes |

