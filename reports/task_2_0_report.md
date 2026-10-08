# Task 2.0 — Rough Set Smoke Test

Generated: 2026-10-08T16:22:11.799365+00:00
Source: `data/processed/behavior_dataset.csv` (subset: 6 techniques x <= 10 records)

## Decision table

| Item | Value |
|---|---|
| Universe \|U\| | 60 |
| Condition attributes C | executor, platform, elevation_required, has_network, has_pipe_or_redirect, has_path, command_length_bucket |
| Decision attribute D | `technique_id` |
| Equivalence classes under IND(C) | 30 |
| Dependency gamma(C, D) | 9/20 = 0.450 |

Largest classes: [9, 8, 5, 3, 3, 2, 2, 2, 2, 2]

## Ambiguity breakdown per technique

`certainty` = lower/upper. A value of 1.0 means every object in the class is
unambiguously that technique; lower values mean the evidence is genuinely ambiguous.

| technique | lower (certain) | upper (possible) | boundary | certainty |
|---|---|---|---|---|
| T1082 | 6 | 14 | 8 | 0.4286 |
| T1105 | 7 | 14 | 7 | 0.5 |
| T1112 | 0 | 17 | 17 | 0.0 |
| T1548.002 | 3 | 21 | 18 | 0.1429 |
| T1552.001 | 5 | 27 | 22 | 0.1852 |
| T1685 | 6 | 20 | 14 | 0.3 |

## Reducts (minimal attribute subsets preserving gamma)

| # | size | attributes |
|---|---|---|
| 1 | 6 | command_length_bucket, elevation_required, has_network, has_path, has_pipe_or_redirect, platform |

**Core** (attributes in every reduct): ['command_length_bucket', 'elevation_required', 'has_network', 'has_path', 'has_pipe_or_redirect', 'platform']

## Attribute significance (drop-one)

| attribute | gamma loss if removed |
|---|---|
| has_path | 1/12 |
| command_length_bucket | 1/12 |
| elevation_required | 1/20 |
| platform | 1/60 |
| has_network | 1/60 |
| has_pipe_or_redirect | 1/60 |
| executor | 0 |

## High-cardinality pitfall (important for Task 2.1)

Adding `primary_binary` (565 distinct values across the full corpus) to the
condition set collapses the partition:

| attribute set | classes | gamma |
|---|---|---|
| C (7 attrs) | 30 | 0.450 |
| C + primary_binary | 42 | 0.767 |

Near-singleton classes make gamma look perfect while the granule has no
discriminative value — it is memorisation, not generalisation. **Raw high-cardinality
attributes must be discretized/coarsened in Task 2.1, not used as-is.**

## Conclusion

The rough-set machinery runs end to end on real behaviour data: indiscernibility
classes, lower/upper approximations, boundary regions, reducts and core all compute.
The thesis core is viable; Task 2.1 can proceed on attribute design.
