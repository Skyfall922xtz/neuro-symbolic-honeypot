# Task 1.6 — Evaluation: does procedure text improve retrieval?

Generated: 2026-10-08T22:40:42.986464+00:00
Model `bge-m3` · definition index 697×1024 ·
procedure index 4074×1024 (697 techniques)

**VERDICT: adding procedure text made retrieval WORSE.** The definition
index wins on every held-out metric. The honest conclusion is to **keep the
Task 1.3 definition index as the retrieval path** and treat the procedure
corpus as a text resource (SLM context, actor attribution), not as an index.

## Query set 1 — held-out Atomic Red Team commands (n = 416)

Real behavioural queries from the frozen TEST split, never used to build either index.
Scored against both indexes with the same embeddings, so the only variable is the index.

| metric | definitions only | + procedures | change |
|---|---|---|---|
| top-1 | 20.0% | 19.0% | **-1.0%** |
| top-3 | 34.9% | 29.8% | **-5.0%** |
| top-5 | 39.4% | 36.8% | **-2.6%** |

## Query set 2 — Task 1.3 golden queries

Hand-written behavioural descriptions, identical to the Task 1.3 gate, so these ranks
are directly comparable with that report.

| query | expected | rank (definitions) | rank (+ procedures) |
|---|---|---|---|
| dump credentials from memory | T1003 | 1 | 4 |
| download a file from the internet | T1105 | 9 | 11 |
| schedule a task to run later | T1053 | 1 | 2 |
| encrypt files for ransom | T1486 | 1 | 2 |
| disable antivirus | T1685 | 7 | 6 |
| enumerate running processes | T1057 | 1 | 1 |

Improved on **1** queries, worsened on **4**, unchanged on
1.

## Why the procedure text hurt (best explanation)

Procedure descriptions are **narrative**, not syntactic. A representative one reads:

> "During Operation Dream Job, Lazarus Group deployed malware designed not to run on
> computers set up in specific locales..."

That sentence is about *actors and campaigns*. A honeypot query is a bare command line
like `whoami`. The definition text ("System Owner/User Discovery — adversaries may
attempt to get information about the system and its users...") is much closer to a
command's *intent* than an actor narrative is, so it retrieves better.

Adding 3,377 extra vectors also gives a wrong technique more chances to score highly on a
vague query — a precision cost with no matching recall benefit, because the procedure
vectors were not more discriminative to begin with.

## What the procedure corpus IS good for

The 18,452 descriptions are not wasted; they are just mis-tasked as a retrieval index:

- **SLM context (Phase 3)** — real behavioural prose is exactly the kind of grounding a
  language model can use when explaining or ranking a verdict.
- **Actor attribution** — they are attached to groups and campaigns, so they support
  "which known actor does this pattern resemble?" (Task 1.5's group→technique edges).
- **Corpus coverage** — they reach 611 techniques against 344 with Atomic tests.

## A finding Phase 4 must confront

This evaluation is also a **semantic-retrieval baseline**, and it beats the granular layer
on ranking:

| system | top-1 | top-3 | top-5 | candidate set |
|---|---|---|---|---|
| semantic retrieval (definitions) | **20.0%** | **34.9%** | **39.4%** | 5 |
| granular layer (Task 3.3) | 12.7% | 21.6% | 28.1% | 31.3 mean |

That is uncomfortable for the thesis and must not be hidden. Two honest readings:

- The granular layer's stated strength was never top-1 — it was **candidate-set
  containment** (57.5% of the time the true TTP is somewhere in its candidate set, versus
  39.4% for semantic top-5). Different operating points.
- But per candidate the semantic layer is far more efficient: 39.4% from 5 candidates
  versus 57.5% from ~31. **The Phase 4 ablation has to compare them at matched candidate
  budgets, or the comparison is meaningless.**

No claim should be made that granular reasoning beats retrieval until that comparison is
run properly.
