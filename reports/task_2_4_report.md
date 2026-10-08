# Task 2.4 — Attribute Reduction

Generated: 2026-10-08T17:27:03.029459+00:00
Source: `data/processed/behavior_table.csv` (1,878 records) · 9 coarsened condition attributes

## The problem this task had to solve

Task 2.1 established that the 9-attribute condition set has **exactly one reduct, and it is
the full set** — every attribute is indispensable, so classical reducts cannot shrink it.
The question therefore becomes: *how much can we drop before discrimination degrades
unacceptably?*

| full set | value |
|---|---|
| attributes | 9 |
| granules | 830 |
| gamma(C, D) | 213/626 (0.340) |
| records certain | 639 (34.0%) |
| records ambiguous | 1,239 |

## Attribute ranking (drop-one significance)

| rank | attribute | gamma loss | (float) |
|---|---|---|---|
| 1 | `binary_family` | 439/1878 | 0.2338 |
| 2 | `arg_count_bucket` | 233/1878 | 0.1241 |
| 3 | `executor` | 199/1878 | 0.1060 |
| 4 | `command_length_bucket` | 193/1878 | 0.1028 |
| 5 | `elevation_required` | 185/1878 | 0.0985 |
| 6 | `has_path` | 82/939 | 0.0873 |
| 7 | `has_network` | 74/939 | 0.0788 |
| 8 | `has_pipe_or_redirect` | 67/939 | 0.0714 |
| 9 | `platform_group` | 61/939 | 0.0650 |

## Best achievable subset at every size (exhaustive)

This enumerates **all 2^9 subsets**, so it is the upper bound on what any subset of a given
size can achieve — no cleverer search can beat it.

| size | gamma | (float) | records lost vs full | (float) | best subset |
|---|---|---|---|---|---|
| 1 | 1/1878 | 0.001 | 319/939 | 0.3397 | binary_family |
| 2 | 7/1878 | 0.004 | 316/939 | 0.3365 | binary_family, platform_group |
| 3 | 47/1878 | 0.025 | 296/939 | 0.3152 | arg_count_bucket, binary_family, executor |
| 4 | 107/1878 | 0.057 | 266/939 | 0.2833 | arg_count_bucket, binary_family, executor, platform_group |
| 5 | 61/626 | 0.097 | 76/313 | 0.2428 | arg_count_bucket, binary_family, command_length_bucket, elevation_required, executor |
| 6 | 145/939 | 0.154 | 349/1878 | 0.1858 | arg_count_bucket, binary_family, command_length_bucket, elevation_required, executor, has_network |
| 7 | 202/939 | 0.215 | 235/1878 | 0.1251 | arg_count_bucket, binary_family, command_length_bucket, elevation_required, executor, has_network, has_path |
| 8 | 517/1878 | 0.275 | 61/939 | 0.0650 | arg_count_bucket, binary_family, command_length_bucket, elevation_required, executor, has_network, has_path, has_pipe_or_redirect |
| 9 | 213/626 | 0.340 | 0 | 0.0000 | arg_count_bucket, binary_family, command_length_bucket, elevation_required, executor, has_network, has_path, has_pipe_or_redirect, platform_group |

**Reduction is expensive.** The best 8-attribute subset loses 122 consistent
records; the curve then decays steeply. The smallest subset retaining at least 90% of the
full gamma still needs **9 attributes**.

## Does greedy elimination find the optimum?

Backward elimination only samples one path through the subset lattice, so it is worth
checking it against the exhaustive optimum above.

| attrs left | greedy gamma | best possible | optimal? |
|---|---|---|---|
| 9 | 0.340 | 0.340 | yes |
| 8 | 0.275 | 0.275 | yes |
| 7 | 0.215 | 0.215 | yes |
| 6 | 0.154 | 0.154 | yes |
| 5 | 0.097 | 0.097 | yes |
| 4 | 0.053 | 0.057 | **no** |
| 3 | 0.025 | 0.025 | yes |
| 2 | 0.003 | 0.004 | **no** |
| 1 | 0.001 | 0.001 | yes |

Greedy is optimal at **7 of 9** sizes, diverging only at
sizes 4, 2. That is a useful sanity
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
122 consistent records. Up to a loss of 100 records the **only** epsilon-reduct is
still the full 9-attribute set.

## Greedy backward elimination

| removed | attrs left | granules | gamma | % certain |
|---|---|---|---|---|
| — | 9 | 830 | 0.340 | 34.0% |
| platform_group | 8 | 716 | 0.275 | 27.5% |
| has_pipe_or_redirect | 7 | 604 | 0.215 | 21.5% |
| has_path | 6 | 468 | 0.154 | 15.4% |
| has_network | 5 | 351 | 0.097 | 9.7% |
| command_length_bucket | 4 | 236 | 0.053 | 5.3% |
| elevation_required | 3 | 149 | 0.025 | 2.5% |
| executor | 2 | 52 | 0.003 | 0.3% |
| arg_count_bucket | 1 | 13 | 0.001 | 0.1% |

## Recommended reduced set

Smallest subset on the elimination curve that retains at least **99% of the full gamma**:

| metric | full set | recommended (9 attrs) |
|---|---|---|
| attributes | 9 | 9 |
| granules | 830 | 830 |
| gamma | 0.340 | 0.340 |
| % records certain | 34.0% | 34.0% |

Recommended attributes: `binary_family`, `platform_group`, `executor`, `elevation_required`, `has_network`, `has_pipe_or_redirect`, `has_path`, `command_length_bucket`, `arg_count_bucket`

## Conclusion

**Attribute reduction is not viable for this representation.** Every one of the nine
attributes carries real discriminative information:

- the classical reduct is the full set;
- even accepting a loss of 100 consistent records, the only epsilon-reduct is still the
  full set;
- dropping a single attribute costs at least 122 consistent records, and the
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
