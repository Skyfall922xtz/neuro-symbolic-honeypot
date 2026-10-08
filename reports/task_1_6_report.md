# Task 1.6 — Procedure-Augmented Semantic Index

Generated: 2026-10-08T22:38:49.739238+00:00
Model: `bge-m3` · index shape: **4,074 × 1024**

## What changed

Task 1.3 embedded **one vector per technique** — its name plus its ATT&CK definition.
That is *definitional* text: it says what a technique IS. A honeypot observes what an
attacker DOES, so the natural retrieval corpus is behavioural.

Task 1.5 recovered **18,452 procedure descriptions** from the `uses` relationships —
prose describing how a specific actor or tool used a specific technique. This index adds
them.

| entry kind | count |
|---|---|
| `definition` | 697 |
| `procedure` | 3,377 |

| metric | value |
|---|---|
| techniques covered | **697** |
| of which via procedures | **611** |
| cap per technique | 8 procedures |
| per-procedure truncation | 800 chars |

## Why one technique now owns many vectors

A single averaged vector per technique would blur 8+ distinct procedures into a mush
that matches nothing well. Instead the ids list is no longer unique and a technique is
scored by its **best-matching vector** (`technique_scores`). Retrieval asks "is there
ANY documented procedure that looks like this command?", which is the question a
honeypot actually has.

## Why the cap is a feature, not a shortcut

Capping at 8 per technique is deliberate. The index's job is
**coverage across techniques**, not volume: a technique with hundreds of procedures would
otherwise flood the ranking with near-duplicates that all resolve to the same answer, and
would crowd out rarer techniques. Selection is deterministic (first N by source id) so the
index is reproducible.

## Coverage gain

| corpus | techniques |
|---|---|
| Atomic Red Team behaviour records | 344 |
| ATT&CK procedure descriptions | **611** |
| definitions (Task 1.3) | 697 |

The procedure corpus covers **611** techniques against **344** with Atomic
tests — roughly **1.8x** the behavioural coverage. It does not
replace the labelled behaviour dataset (procedures carry no command strings to classify),
but it materially widens what the semantic layer can recognise.

## Notes

- The procedure prose is read from the pinned raw bundle, not duplicated into
  `data/processed/`; only the vectors are stored (`*.npz`, gitignored).
- Whether this actually improves retrieval is measured in
  `scripts/33_eval_procedure_retrieval.py` — the index is not assumed to be better.
