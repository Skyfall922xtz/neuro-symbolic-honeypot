# Task 2.3 — Rough / Fuzzy Approximations and Boundary Regions

Generated: 2026-10-08T16:56:38.049159+00:00
Source: `data/processed/behavior_table.csv` (1,878 records) · attrs = the 9 coarsened condition attributes

## The fuzzy bridge

Fuzzy sets enter through the **rough membership function**, which is a genuine fuzzy
membership degree induced by the rough partition — no hand-authored membership functions:

```
mu_X(x) = |[x]_B  intersect  X| / |[x]_B|
```

`mu = 1.0` means the whole granule is that TTP (certain). `mu = 0.5` means half the
granule is. This is what makes the method *Rough + Fuzzy* rather than rough-only.

## Lower / upper / boundary

Classic rough sets are the beta = 1.0 case of **variable-precision rough sets**:
lower = granules at least beta-pure, upper = granules with more than (1 - beta) support.

| beta | value | lower (certain) | upper (possible) | boundary (ambiguous) | % records certain |
|---|---|---|---|---|---|
| 1 | 1.000 | 619 | 7,369 | 6,750 | 33.0% |
| 9/10 | 0.900 | 619 | 4,027 | 3,408 | 33.0% |
| 3/4 | 0.750 | 689 | 2,142 | 1,453 | 36.7% |
| 2/3 | 0.667 | 873 | 1,604 | 731 | 46.5% |
| 3/5 | 0.600 | 914 | 1,493 | 579 | 48.7% |

At beta = 1.0 (classic) **619 records are certainly associated** with some
TTP and **6,750 sit in a boundary region**. Relaxing to beta = 3/5
raises certain evidence to 914 records and shrinks the boundary to
579 — the explicit precision/coverage trade-off the granular layer
makes visible and tunable.

## Per-TTP approximations (beta = 1.0, ten most frequent TTPs)

| technique | records | lower | upper | boundary | certainty (lower/upper) |
|---|---|---|---|---|---|
| T1112 | 92 | 4 | 215 | 211 | 0.02 |
| T1685 | 78 | 33 | 283 | 250 | 0.12 |
| T1082 | 41 | 13 | 117 | 104 | 0.11 |
| T1105 | 39 | 25 | 98 | 73 | 0.26 |
| T1552.001 | 32 | 18 | 63 | 45 | 0.29 |
| T1548.002 | 28 | 1 | 171 | 170 | 0.01 |
| T1686 | 25 | 8 | 94 | 86 | 0.09 |
| T1087.002 | 24 | 9 | 137 | 128 | 0.07 |
| T1018 | 23 | 7 | 100 | 93 | 0.07 |
| T1059.001 | 22 | 8 | 71 | 63 | 0.11 |

## Per-record verdicts

Each record is either **certain** (its granule is decision-pure, exactly one candidate) or
**ambiguous** (a ranked candidate list).

| metric | value |
|---|---|
| Records | 1,878 |
| Certain | 619 (33.0%) |
| Ambiguous | 1,259 |
| Max candidates for one record | 16 |

Candidate-count histogram:

| candidates | records |
|---|---|
| 1 | 619 |
| 2 | 403 |
| 3 | 175 |
| 4 | 121 |
| 5 | 106 |
| 6 | 78 |
| 7 | 29 |
| 8 | 31 |
| 9 | 58 |
| 10 | 166 |
| 11 | 23 |
| 14 | 15 |
| 15 | 23 |
| 16 | 31 |

## Most ambiguous records

The hardest cases — a single-label classifier must guess here; the granular layer keeps
the full candidate set with membership degrees.

| record | # candidates | top | top mu | candidates |
|---|---|---|---|---|
| 23 | 16 | T1552.001 | 0.19 | T1552.001, T1046, T1518, T1555, T1555.003 … |
| 129 | 16 | T1552.001 | 0.19 | T1552.001, T1046, T1518, T1555, T1555.003 … |
| 235 | 16 | T1552.001 | 0.19 | T1552.001, T1046, T1518, T1555, T1555.003 … |
| 236 | 16 | T1552.001 | 0.19 | T1552.001, T1046, T1518, T1555, T1555.003 … |
| 237 | 16 | T1552.001 | 0.19 | T1552.001, T1046, T1518, T1555, T1555.003 … |
| 238 | 16 | T1552.001 | 0.19 | T1552.001, T1046, T1518, T1555, T1555.003 … |
| 599 | 16 | T1552.001 | 0.19 | T1552.001, T1046, T1518, T1555, T1555.003 … |
| 704 | 16 | T1552.001 | 0.19 | T1552.001, T1046, T1518, T1555, T1555.003 … |
| 828 | 16 | T1552.001 | 0.19 | T1552.001, T1046, T1518, T1555, T1555.003 … |
| 871 | 16 | T1552.001 | 0.19 | T1552.001, T1046, T1518, T1555, T1555.003 … |

## Notes

- Memberships are exact `Fraction`s, so beta comparisons are exact (no float epsilon).
- A record with one candidate always has membership 1.0 — a granule cannot be
  "mostly one target but only list that target".
- **VPRS constraint: beta must be in (0.5, 1].** With lower = `{mu >= beta}` and
  upper = `{mu > 1 - beta}`, a beta <= 0.5 lets a record satisfy lower while failing
  upper, so `lower subset of upper` — the defining property of a rough set — breaks.
  Measured at beta = 0.5 this gave lower = 1,463 > upper = 933. The bound is enforced
  in code, not assumed.
- Task 2.4 will use this to prune attributes; Phase 3 will feed these candidate sets and
  memberships to the SLM + knowledge graph as the uncertainty representation.
