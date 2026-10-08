# Task 2.4 — Attribute Reduction

Generated: 2026-10-08T17:08:30.815130+00:00
Source: `data/processed/behavior_table.csv` (1,878 records) · 9 coarsened condition attributes

## The problem this task had to solve

Task 2.1 established that the 9-attribute condition set has **exactly one reduct, and it is
the full set** — every attribute is indispensable, so classical reducts cannot shrink it.
The question therefore becomes: *how much can we drop before discrimination degrades
unacceptably?*

| full set | value |
|---|---|
| attributes | 9 |
| granules | 815 |
| gamma(C, D) | 619/1878 (0.330) |
| records certain | 619 (33.0%) |
| records ambiguous | 1,259 |

## Attribute ranking (drop-one significance)

| rank | attribute | gamma loss | (float) |
|---|---|---|---|
| 1 | `binary_family` | 419/1878 | 0.2231 |
| 2 | `arg_count_bucket` | 233/1878 | 0.1241 |
| 3 | `elevation_required` | 33/313 | 0.1054 |
| 4 | `executor` | 33/313 | 0.1054 |
| 5 | `command_length_bucket` | 32/313 | 0.1022 |
| 6 | `has_path` | 53/626 | 0.0847 |
| 7 | `has_network` | 71/939 | 0.0756 |
| 8 | `has_pipe_or_redirect` | 68/939 | 0.0724 |
| 9 | `platform_group` | 59/939 | 0.0628 |

## Best achievable subset at every size (exhaustive)

This enumerates **all 2^9 subsets**, so it is the upper bound on what any subset of a given
size can achieve — no cleverer search can beat it.

| size | gamma | (float) | records lost vs full | (float) | best subset |
|---|---|---|---|---|---|
| 1 | 1/1878 | 0.001 | 103/313 | 0.3291 | binary_family |
| 2 | 4/939 | 0.004 | 611/1878 | 0.3253 | binary_family, platform_group |
| 3 | 49/1878 | 0.026 | 95/313 | 0.3035 | arg_count_bucket, binary_family, platform_group |
| 4 | 101/1878 | 0.054 | 259/939 | 0.2758 | arg_count_bucket, binary_family, elevation_required, executor |
| 5 | 91/939 | 0.097 | 437/1878 | 0.2327 | arg_count_bucket, binary_family, command_length_bucket, elevation_required, executor |
| 6 | 289/1878 | 0.154 | 55/313 | 0.1757 | arg_count_bucket, binary_family, command_length_bucket, elevation_required, executor, has_network |
| 7 | 391/1878 | 0.208 | 38/313 | 0.1214 | arg_count_bucket, binary_family, command_length_bucket, elevation_required, executor, has_network, has_path |
| 8 | 167/626 | 0.267 | 59/939 | 0.0628 | arg_count_bucket, binary_family, command_length_bucket, elevation_required, executor, has_network, has_path, has_pipe_or_redirect |
| 9 | 619/1878 | 0.330 | 0 | 0.0000 | arg_count_bucket, binary_family, command_length_bucket, elevation_required, executor, has_network, has_path, has_pipe_or_redirect, platform_group |

**Reduction is expensive.** The best 8-attribute subset loses 118 consistent
records; the curve then decays steeply. The smallest subset retaining at least 90% of the
full gamma still needs **9 attributes**.

## Does greedy elimination find the optimum?

Backward elimination only samples one path through the subset lattice, so it is worth
checking it against the exhaustive optimum above.

| attrs left | greedy gamma | best possible | optimal? |
|---|---|---|---|
| 9 | 0.330 | 0.330 | yes |
| 8 | 0.267 | 0.267 | yes |
| 7 | 0.208 | 0.208 | yes |
| 6 | 0.154 | 0.154 | yes |
| 5 | 0.097 | 0.097 | yes |
| 4 | 0.054 | 0.054 | yes |
| 3 | 0.024 | 0.026 | **no** |
| 2 | 0.003 | 0.004 | **no** |
| 1 | 0.001 | 0.001 | yes |

Greedy is optimal at **7 of 9** sizes, diverging only at
sizes 3, 2. That is a useful sanity
result: the elimination curve below is not a greedy artifact for the larger subsets.

## epsilon-approximate reducts

A subset B is an epsilon-reduct if `gamma(B, D) >= gamma(C, D) - epsilon`. epsilon is
expressed as *how many consistent records we are willing to lose* — easier to reason about
than an abstract tolerance.

| allowed record loss | # reducts | reduct sizes | smallest size | example smallest reduct |
|---|---|---|---|---|
| 0 | 1 | 9 | 9 | arg_count_bucket, binary_family, command_length_bucket, elevation_required, executor, has_network, has_path, has_pipe_or_redirect, platform_group |
| 10 | 1 | 9 | 9 | arg_count_bucket, binary_family, command_length_bucket, elevation_required, executor, has_network, has_path, has_pipe_or_redirect, platform_group |
| 25 | 1 | 9 | 9 | arg_count_bucket, binary_family, command_length_bucket, elevation_required, executor, has_network, has_path, has_pipe_or_redirect, platform_group |
| 50 | 1 | 9 | 9 | arg_count_bucket, binary_family, command_length_bucket, elevation_required, executor, has_network, has_path, has_pipe_or_redirect, platform_group |
| 100 | 1 | 9 | 9 | arg_count_bucket, binary_family, command_length_bucket, elevation_required, executor, has_network, has_path, has_pipe_or_redirect, platform_group |
| 150 | 3 | 8 | 8 | arg_count_bucket, binary_family, command_length_bucket, elevation_required, executor, has_network, has_path, has_pipe_or_redirect |
| 200 | 7 | 8 | 8 | arg_count_bucket, binary_family, command_length_bucket, elevation_required, executor, has_network, has_path, has_pipe_or_redirect |

Note the threshold: reduction only becomes possible at all once you accept losing around
118 consistent records. Up to a loss of 100 records the **only** epsilon-reduct is
still the full 9-attribute set.

## Greedy backward elimination

| removed | attrs left | granules | gamma | % certain |
|---|---|---|---|---|
| — | 9 | 815 | 0.330 | 33.0% |
| platform_group | 8 | 701 | 0.267 | 26.7% |
| has_pipe_or_redirect | 7 | 586 | 0.208 | 20.8% |
| has_path | 6 | 457 | 0.154 | 15.4% |
| has_network | 5 | 343 | 0.097 | 9.7% |
| command_length_bucket | 4 | 230 | 0.054 | 5.4% |
| elevation_required | 3 | 146 | 0.024 | 2.4% |
| executor | 2 | 52 | 0.003 | 0.3% |
| arg_count_bucket | 1 | 13 | 0.001 | 0.1% |

## Recommended reduced set

Smallest subset on the elimination curve that retains at least **99% of the full gamma**:

| metric | full set | recommended (9 attrs) |
|---|---|---|
| attributes | 9 | 9 |
| granules | 815 | 815 |
| gamma | 0.330 | 0.330 |
| % records certain | 33.0% | 33.0% |

Recommended attributes: `binary_family`, `platform_group`, `executor`, `elevation_required`, `has_network`, `has_pipe_or_redirect`, `has_path`, `command_length_bucket`, `arg_count_bucket`

## Conclusion

**Attribute reduction is not viable for this representation.** Every one of the nine
attributes carries real discriminative information:

- the classical reduct is the full set;
- even accepting a loss of 100 consistent records, the only epsilon-reduct is still the
  full set;
- dropping a single attribute costs at least 118 consistent records, and the
  exhaustive best-subset curve confirms no smaller combination does better;
- the best subset at 90% of full gamma still requires all 9 attributes.

This is a legitimate negative result, and a useful one: the granular representation
genuinely needs all nine attributes, so **Phase 3 should carry the full feature set** rather
than trading accuracy for a smaller feature vector. It also means attribute reduction is not
a lever for reducing computational cost in this system — a finding worth stating explicitly
in the write-up.

## Notes

- gamma alone can hide a much larger boundary region, so the tables also report the share of
  *certain* records, computed with the Task 2.3 membership machinery.
- Ties in elimination and in the exhaustive search are broken by attribute name so results
  are deterministic.
