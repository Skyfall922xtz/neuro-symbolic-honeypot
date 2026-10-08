# Task 1.7 — Platform Transfer: does hard-partitioning on platform cost us?

Generated: 2026-10-08T23:17:34.071354+00:00
Train 1,462 / test 416 · frozen split · exact `Fraction` weights throughout

## VERDICT

**Platform weighting is not a meaningful lever. Keep the current 9-attribute set
(variant A).** Two findings, one of which corrects an earlier claim:

1. **Unix is NOT worse than Windows.** Unix top-1 **16%** vs Windows
   **12%**. The earlier assumption that a Linux deployment would underperform
   was wrong, and the numbers say so.
2. **The "18.4% ceiling" was wrong for this engine.** That figure was the *exact-key*
   reachable set. The fuzzy similarity from Task 3.3 already crosses platform
   boundaries: a unix query surfaces **229 of 344** techniques under
   the current hard partition, rising only to **237** if platform is removed
   entirely. The hard ceiling never applied.

The three variants differ by well under a percentage point on top-1, and the wider
candidate set of variant B explains most of its small in-upper gain. There is no clean
win, so the simpler and more principled option stands: `platform_group` IS discriminative
(`reg` vs `cat`), and discarding real information for a within-noise gain is not a
trade worth making.

## The question

The system is **platform-agnostic**: it infers TTPs from command behaviour, and
`platform_group` is one of nine condition attributes rather than a deployment constraint.

## Variants

| variant | condition set |
|---|---|
| **A** | full 9 attributes — `platform_group` is a hard partition (current behaviour) |
| **B** | 8 attributes — `platform_group` removed entirely |
| **C** | 9 attributes, but `platform_group` weighted **down 10x** (soft partition) |

## Overall (held-out, all platforms)

| variant | top-1 | top-3 | true TTP in candidate set | mean candidate set |
|---|---|---|---|---|
| A: 9 attrs (hard partition) | 12.5% | 21.2% | 55.3% | 29.3 |
| B: 8 attrs (no platform) | 12.7% | 22.1% | 58.2% | 31.7 |
| C: 9 attrs, platform soft | 12.5% | 20.9% | 55.8% | 29.7 |

Best top-1: **B: 8 attrs (no platform)** (12.7%), a +0.2% change versus variant A.

## Per platform (top-1)

| platform | n | A top-1 | B top-1 | C top-1 |
|---|---|---|---|---|
| cloud | 14 | 0% | 7% | 0% |
| macos | 25 | 12% | 16% | 12% |
| multi | 38 | 13% | 13% | 13% |
| unix | 68 | 16% | 15% | 16% |
| windows | 271 | 12% | 12% | 12% |

Unix leads on top-1 despite having the fewest records per technique, which suggests the
unix commands in the corpus are more *distinctive* than the Windows ones — Windows
behaviour is dominated by a handful of families (`reg`, `powershell`, `echo`) that many
techniques share.

## Techniques a UNIX query can surface

| variant | techniques (of 344 in corpus) |
|---|---|
| A: 9 attrs (hard partition) | 229 |
| B: 8 attrs (no platform) | 237 |
| C: 9 attrs, platform soft | 229 |

## What this means for the project

- **The honeypot stays platform-agnostic.** No Linux-only constraint, no Windows-only
  constraint. The method is about command behaviour, not operating systems.
- **Evaluate on the full corpus** and report per platform, as above. That is a stronger
  result than a single-platform evaluation and it directly answers whether granular
  reasoning transfers across platforms — it does, with unix slightly ahead.
- **No new data is required to "fix" the platform balance.** The imbalance is a data
  coverage fact worth stating in the write-up, not a performance defect to repair.

## Notes

- No new data was added. Only the granulation changed, so any difference is attributable
  to attribute weighting and nothing else.
- n=416 held-out rows; a 0.2% top-1 difference is roughly one row. Differences this small
  should not drive a modelling decision.
