# Task 2.2 — Behavioural Granules

Generated: 2026-10-08T17:26:53.733877+00:00
Source: `data/processed/behavior_table.csv` (1,878 records) · KG edges from `attack_edges.json`

## What a granule is

An equivalence class under IND(B): the records that are *indistinguishable* given the
attribute subset B. It is the object the Rough/Fuzzy layer reasons over. A granule with
purity 1.0 is certain evidence; a mixed granule is the ambiguity this project represents
rather than hides.

## Multi-granularity view

The same universe seen through progressively finer attribute subsets — the "granular"
part of granular computing. Coarsening loses discriminative power but merges records into
reusable concepts; refining recovers power but shatters concepts.

| level | attrs | granules | certain | ambiguous | records in certain | mean purity | mean size |
|---|---|---|---|---|---|---|---|
| L1 family | 1 | 13 | 1 | 12 | 1 | 0.239 | 144.46 |
| L2 +platform | 2 | 45 | 6 | 39 | 7 | 0.375 | 41.73 |
| L3 +executor+elevation | 4 | 128 | 30 | 98 | 39 | 0.497 | 14.67 |
| L4 +network+pipe+path | 7 | 403 | 172 | 231 | 207 | 0.655 | 4.66 |
| L5 full condition set | 9 | 830 | 548 | 282 | 639 | 0.818 | 2.26 |

Purity rises monotonically with refinement (0.240 -> 0.812) — the expected granularity
lattice. Note the trade-off: the coarse L1 view has only 13 granules (reusable concepts)
but almost no certain evidence; the fine L5 view has 815 granules and 529 certain ones,
but each granule covers far fewer records.

## Certain granules (full condition set, examples)

| size | dominant technique | attributes |
|---|---|---|
| 11 | T1552.001 | binary_family, platform_group, executor, elevation_required, has_network, has_pipe_or_redirect, has_path, command_length_bucket, arg_count_bucket |
| 7 | T1546.008 | binary_family, platform_group, executor, elevation_required, has_network, has_pipe_or_redirect, has_path, command_length_bucket, arg_count_bucket |
| 6 | T1055.009 | binary_family, platform_group, executor, elevation_required, has_network, has_pipe_or_redirect, has_path, command_length_bucket, arg_count_bucket |
| 4 | T1218.011 | binary_family, platform_group, executor, elevation_required, has_network, has_pipe_or_redirect, has_path, command_length_bucket, arg_count_bucket |
| 4 | T1497.001 | binary_family, platform_group, executor, elevation_required, has_network, has_pipe_or_redirect, has_path, command_length_bucket, arg_count_bucket |
| 3 | T1105 | binary_family, platform_group, executor, elevation_required, has_network, has_pipe_or_redirect, has_path, command_length_bucket, arg_count_bucket |
| 3 | T1110.001 | binary_family, platform_group, executor, elevation_required, has_network, has_pipe_or_redirect, has_path, command_length_bucket, arg_count_bucket |
| 3 | T1201 | binary_family, platform_group, executor, elevation_required, has_network, has_pipe_or_redirect, has_path, command_length_bucket, arg_count_bucket |

## Most ambiguous granules (full condition set)

Larger candidate sets = more genuinely uncertain evidence.

| size | purity | # candidate TTPs | candidates |
|---|---|---|---|
| 63 | 0.73 | 10 | T1012, T1036.004, T1112, T1546, T1546.012 … |
| 31 | 0.19 | 16 | T1003.002, T1021.003, T1046, T1087.002, T1110.003 … |
| 23 | 0.39 | 10 | T1003.002, T1021.001, T1053.005, T1070.005, T1112 … |
| 23 | 0.22 | 15 | T1018, T1033, T1059.001, T1069.002, T1087.002 … |
| 16 | 0.44 | 9 | T1036.002, T1048.003, T1053.005, T1110.003, T1218 … |
| 16 | 0.38 | 10 | T1053.005, T1055.012, T1059.005, T1110.003, T1115 … |
| 16 | 0.31 | 10 | T1133, T1207, T1218, T1491.001, T1505.005 … |
| 15 | 0.13 | 14 | T1003.006, T1016.001, T1059, T1059.010, T1069.001 … |
| 14 | 0.50 | 6 | T1016, T1083, T1098, T1137.005, T1491.001 … |
| 14 | 0.36 | 8 | T1021.001, T1082, T1112, T1137.004, T1547.001 … |
| 13 | 0.15 | 10 | T1010, T1016, T1018, T1069.002, T1087.002 … |
| 13 | 0.69 | 5 | T1016, T1055.004, T1548.002, T1574.001, T1685.001 |

## Neuro-symbolic link: tactic coherence

Each granule's candidate techniques are mapped to MITRE ATT&CK **tactics** using the
Task 1.1 knowledge-graph edges. This tells us whether an ambiguous granule is ambiguous
*within* one attacker goal or *across* goals.

A crucial distinction: a **certain** granule (one technique) can still span several tactics,
because one ATT&CK technique legitimately belongs to multiple tactics (T1055 is both
`stealth` and `privilege-escalation`). That is not ambiguity, so it is counted separately
from genuine cross-goal ambiguity.

| class | granules | share |
|---|---|---|
| Certain, single tactic | 465 | 56.0% |
| Certain, multi-tactic (technique-level, NOT ambiguity) | 83 | 10.0% |
| Ambiguous, single tactic (uncertain but same goal) | 35 | 4.2% |
| **Ambiguous AND cross-goal** | 247 | 29.8% |
| No KG resolution | 0 | 0.0% |

**87.6% of ambiguous granules span multiple attacker goals** — these are the cases
where a single-label classifier is forced to guess and granular reasoning has the most to
offer.

Tactic histogram (granules touching each tactic):

| tactic | granules |
|---|---|
| stealth | 211 |
| discovery | 209 |
| privilege-escalation | 168 |
| defense-impairment | 165 |
| persistence | 160 |
| credential-access | 160 |
| execution | 132 |
| command-and-control | 78 |
| collection | 63 |
| impact | 52 |
| lateral-movement | 27 |
| initial-access | 27 |

### Cross-goal ambiguity (the interesting cases)

| size | # candidates | candidates |
|---|---|---|
| 63 | 10 | T1012, T1036.004, T1112, T1546 … |
| 31 | 16 | T1003.002, T1021.003, T1046, T1087.002 … |
| 23 | 10 | T1003.002, T1021.001, T1053.005, T1070.005 … |
| 23 | 15 | T1018, T1033, T1059.001, T1069.002 … |
| 16 | 9 | T1036.002, T1048.003, T1053.005, T1110.003 … |
| 16 | 10 | T1053.005, T1055.012, T1059.005, T1110.003 … |
| 16 | 10 | T1133, T1207, T1218, T1491.001 … |
| 15 | 14 | T1003.006, T1016.001, T1059, T1059.010 … |

## Notes

- Granule membership indices refer to row order in `behavior_table.csv`.
- `granules.json` stores every level, granule, its decision profile and member indices.
- Task 2.3 will compute lower/upper approximations and boundary regions from these
  granules; Task 2.4 will attack the attribute set with significance-based pruning
  (reducts alone will not shrink it — see the Task 2.1 finding).
