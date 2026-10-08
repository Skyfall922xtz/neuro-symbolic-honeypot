# Task 2.1 — Observation Representation & Attribute Coarsening

Generated: 2026-10-08T17:26:53.293859+00:00
Source: `data/processed/behavior_dataset.csv` (1,878 records) -> `behavior_table.csv`

## Attribute cardinalities

| attribute | distinct values |
|---|---|
| `primary_binary` | 565 |
| `binary_family` | 13 |
| `platform_group` | 5 |
| `executor` | 5 |
| `elevation_required` | 2 |
| `has_network` | 2 |
| `has_pipe_or_redirect` | 2 |
| `has_path` | 2 |
| `command_length_bucket` | 3 |
| `arg_count_bucket` | 5 |

## Coarsening, measured like-for-like

The comparison below is deliberately **single attribute vs single attribute**. Comparing
the 9-attribute set against one raw attribute would be apples-to-oranges: more attributes
always yields a finer partition, so it would look worse for a purely combinatorial reason.

A granule of size 1 is a fingerprint of one record — it cannot generalise to any unseen
command. The singleton fraction is therefore the real test of a reusable representation.

| representation | distinct values | classes | singleton classes | % records in singletons | mean class size | median | gamma (all) |
|---|---|---|---|---|---|---|---|
| primary_binary (RAW, 1 attr) | 565 | 565 | 352 | 18.7% | 3.32 | 1 | 0.293 |
| binary_family (COARSENED, 1 attr) | 13 | 13 | 1 | 0.1% | 144.46 | 59 | 0.001 |
| full condition set (9 attrs) | 830 | 830 | 485 | 25.8% | 2.26 | 1 | 0.340 |

Coarsening `primary_binary` (565 values) into `binary_family`
(13 values) removes **351
singleton granules** and raises the mean granule size from 3.32 to
144.5. 18.7% of records were previously
isolated in a granule of their own; that drops to 0.1%. Many
commands now *share* a granule, which is what makes it a reusable behavioural category
rather than a fingerprint.

### A caveat worth recording

gamma is deliberately **not** used as the argument for coarsening, and two tempting
measurements were rejected during this task:

1. **train/test gamma** — measured gamma(test) > gamma(train) for both representations
   (raw 0.363 vs 0.315; coarsened 0.651 vs 0.352). That looks like good generalisation but
   is a **sample-size artifact**: the test split is smaller, so its granules are more often
   decision-pure. Reporting it would have been misleading.
2. **singletons of the full set vs one raw attribute** — the 9-attribute set has *more*
   singletons (485) than raw `primary_binary` alone, but only
   because 9 dimensions always partition finer than 1. Not evidence either way.

The Task 2.0 subset result (adding `primary_binary` pushed gamma 0.450 -> 0.767 by
collapsing classes toward singletons) remains the clean demonstration of the memorisation
failure mode.

## Behavioural family distribution

| family | records | share |
|---|---|---|
| other | 494 | 26.3% |
| execution | 333 | 17.7% |
| script_construct | 253 | 13.5% |
| file_ops | 248 | 13.2% |
| persistence | 220 | 11.7% |
| discovery | 108 | 5.8% |
| empty | 59 | 3.1% |
| shell | 55 | 2.9% |
| defense_evasion | 36 | 1.9% |
| unresolved_input | 35 | 1.9% |
| network_transfer | 32 | 1.7% |
| impact | 4 | 0.2% |
| credential_access | 1 | 0.1% |

## Reducts on the full corpus

| # | size | attributes |
|---|---|---|
| 1 | 9 | arg_count_bucket, binary_family, command_length_bucket, elevation_required, executor, has_network, has_path, has_pipe_or_redirect, platform_group |

**Core:** ['arg_count_bucket', 'binary_family', 'command_length_bucket', 'elevation_required', 'executor', 'has_network', 'has_path', 'has_pipe_or_redirect', 'platform_group']

Note: with 9 coarsened attributes the single reduct is the full set —
each attribute is genuinely indispensable at this granularity. That is expected for a
9-attribute set where no attribute is redundant, and it is why Task 2.4 will need
significance-based pruning rather than relying on reducts to shrink the set.

## Attribute significance (drop-one)

| attribute | gamma loss if removed |
|---|---|
| binary_family | 439/1878 |
| arg_count_bucket | 233/1878 |
| executor | 199/1878 |
| command_length_bucket | 193/1878 |
| elevation_required | 185/1878 |
| has_path | 82/939 |
| has_network | 74/939 |
| has_pipe_or_redirect | 67/939 |
| platform_group | 61/939 |

## Most ambiguous techniques (largest boundary region)

| technique | lower (certain) | upper (possible) | boundary | certainty |
|---|---|---|---|---|
| T1685 | 33 | 277 | 244 | 0.1191 |
| T1112 | 4 | 215 | 211 | 0.0186 |
| T1548.002 | 1 | 171 | 170 | 0.0058 |
| T1547.001 | 1 | 143 | 142 | 0.007 |
| T1087.002 | 9 | 137 | 128 | 0.0657 |
| T1546 | 2 | 111 | 109 | 0.018 |
| T1082 | 14 | 114 | 100 | 0.1228 |
| T1135 | 3 | 103 | 100 | 0.0291 |
| T1110.003 | 2 | 99 | 97 | 0.0202 |
| T1218 | 3 | 99 | 96 | 0.0303 |

## Notes

- `unresolved_input` = Atomic Red Team `#{placeholder}` arguments that were never
  substituted; `script_construct` = shell/PowerShell language syntax (if/for/[, $vars)
  and cmdlets that are not standalone tools. Both are represented explicitly rather
  than being mistaken for binaries.
- The family map is deliberately curated and single-valued so the discretization is
  deterministic; see `src/gnsr/granular/behavior_table.py`.
- These attributes are the input to Tasks 2.2-2.4 (granules, approximations, reducts).
