# Task 4.4 — Closed-loop evaluation

The Task 4.1 replay is an **open loop**: the response never changes what the attacker does next, so dwell time and engagement were only ever measurable as *intent*. Here a deterministic attacker **reacts** to the response, so the response has consequences.

**Mechanism.** After each turn the attacker updates a suspicion score on *coherence* — whether the honeypot's action targets the behaviour the attacker is ACTUALLY exhibiting. A correct verdict yields a coherent response and suspicion decays; a wrong verdict yields a response aimed at the wrong behaviour and suspicion rises. Repeating the same action also raises suspicion, because a real system varies its output. The attacker abandons at suspicion ≥ 1.0.

Everything is deterministic — no RNG — so a difference between controllers is attributable to the controller.

| controller | dwell time (turns) | attacker completed its objective | attacker abandoned early | responses coherent with true behaviour | final attacker suspicion | candidate-set narrowing (TTPs) | surviving candidates at end | intelligence yield (distinct TTPs) |
|---|---|---|---|---|---|---|---|---|
| fixed stall | 3.00 | 0.0% | 100.0% | 0.0% | 1.220 | 6.79 | 24.7 | 1.34 |
| granular adaptive | 3.94 | 14.2% | 85.8% | 17.0% | 1.021 | 6.83 | 24.7 | 1.36 |
| oracle (upper bound) | 5.58 | 42.3% | 57.7% | 47.4% | 0.692 | 6.87 | 24.6 | 1.41 |
| static (expose_system_inventory) | 3.17 | 2.0% | 98.0% | 3.2% | 1.198 | 6.80 | 24.7 | 1.35 |

## What this shows

- the adaptive controller changes dwell time by **+0.78 turns** and intelligence yield by **+0.01 TTPs** versus the static honeypot
- it abandons on 85.8% of sessions vs 98.0% for static
- the oracle ceiling is 5.58 turns, so the adaptive controller reaches **71% of what a perfect response policy would achieve** — the remaining gap is the classification error, not the response policy

Every controller runs the SAME classifier and differs ONLY in how the action is chosen, so a dwell-time difference is attributable to the **response policy** rather than to the classifier.

## Robustness — the ordering must not be an artefact of one parameter

The repeat penalty is the term that could be accused of rigging the comparison in the adaptive arm's favour, so the sweep includes `repeat=0.0` (switched off entirely).

| setting | fixed stall | granular adaptive | oracle (upper bound) | static (expose_system_inventory) | adaptive > static |
|---|---|---|---|---|---|
| repeat=0.0,rise=0.2 | 5.00 | 5.68 | 6.70 | 5.16 | yes |
| repeat=0.0,rise=0.34 | 3.00 | 3.98 | 5.65 | 3.21 | yes |
| repeat=0.0,rise=0.5 | 2.00 | 3.02 | 4.89 | 2.21 | yes |
| repeat=0.05,rise=0.2 | 5.00 | 5.67 | 6.69 | 5.14 | yes |
| repeat=0.05,rise=0.34 | 3.00 | 3.97 | 5.63 | 3.19 | yes |
| repeat=0.05,rise=0.5 | 2.00 | 3.01 | 4.87 | 2.19 | yes |
| repeat=0.1,rise=0.2 | 4.00 | 4.99 | 6.26 | 4.17 | yes |
| repeat=0.1,rise=0.34 | 3.00 | 3.94 | 5.58 | 3.17 | yes |
| repeat=0.1,rise=0.5 | 2.00 | 3.01 | 4.87 | 2.16 | yes |
| repeat=0.2,rise=0.2 | 3.00 | 4.21 | 5.67 | 3.17 | yes |
| repeat=0.2,rise=0.34 | 3.00 | 3.93 | 5.55 | 3.12 | yes |
| repeat=0.2,rise=0.5 | 2.00 | 2.98 | 4.86 | 2.15 | yes |

