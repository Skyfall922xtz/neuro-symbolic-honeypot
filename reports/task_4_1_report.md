# Task 4.1 — Deterministic Replay Harness

Generated: 2026-10-09T01:38:43.496052+00:00
Sessions: **253** (one per technique) · observations: **398** ·
max 8 commands per session

## What this is

A scripted attacker is a `ReplaySession`: an ordered list of observations that all carry
the same ground-truth technique — an attacker pursuing one objective. A `SystemConfig`
maps an observation to a prediction. The harness runs any config over the same sessions
and reports the same metrics, which is exactly what an ablation needs.

**Determinism is the point.** If the attacker were random, every run would differ and any
gap between ablation arms could be noise. Fixing the input means a difference between two
configs is attributable to the config.

## What this is NOT — and the plan to fix it

Replay is an **open loop**: the honeypot's response never changes what the attacker does
next. So dwell time and engagement can only be measured as *intent*, never as effect, and
the word **adaptive** is not actually tested by this harness alone.

**Task 4.2** adds a closed-loop driver: a deterministic attacker policy that reacts to the
honeypot's response. Still reproducible, but now the response has consequences — which is
the only way to test the adaptivity claim.

## Smoke pass (harness validation)

Two arms only, to prove the plumbing. The full ablation is Task 4.3.

| config | top-1 | top-3 | true TTP in candidate set | macro F1 | mean candidate set | latency (ms) | TTPs/session |
|---|---|---|---|---|---|---|---|
| A: static (majority class) | 2.0% | 6.0% | 2.0% | 0.000 | 1.0 | 0.00 | 1.0 |
| D: rough-fuzzy granular (KG annotates only) | 11.1% | 20.4% | 55.5% | 0.045 | 31.3 | 4.00 | 1.4 |

## Session shape

| metric | value |
|---|---|
| sessions | 253 |
| observations | 398 |
| largest session | 8 commands |
| smallest session | 1 commands |

## Notes

- The static arm is deliberately stupid — always answer the most frequent training
  technique. It is the floor the project has to clear, and reporting it keeps the
  headline numbers honest.
- Latency is measured per prediction inside the harness, so it includes the granular
  lookup and (for the semantic arm in Task 4.3) the embedding call. It is not a
  theoretical figure.
- `TTPs/session` counts distinct techniques a config names in one session; for the static
  arm it is 1 by construction.
