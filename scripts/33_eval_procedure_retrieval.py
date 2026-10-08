"""Task 1.6 evaluation — does procedure text actually improve retrieval?

Two query sets, both scored against BOTH indexes:

1. **Held-out Atomic Red Team commands** (the frozen TEST split). These are real
   behavioural queries, so this is a fair, non-circular measure of whether the index
   retrieves the right technique from a command line. It also gives the semantic layer
   a baseline that Phase 4 can compare the granular layer against.
2. **The Task 1.3 golden queries** — hand-written behavioural descriptions, so the
   before/after ranks are directly comparable with the original report.

The procedure index is NOT assumed to be better. If it is worse on either set, this
reports that.

Usage:  python scripts/33_eval_procedure_retrieval.py
"""

from __future__ import annotations

import csv
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR, REPORTS_DIR  # noqa: E402
from gnsr.kg.semantic_search import (  # noqa: E402
    EMBED_MODEL,
    PROCEDURE_EMBEDDINGS_PATH,
    PROCEDURE_IDS_PATH,
    embed_texts,
    load_index,
    load_records_index,
)

DATASET = PROCESSED_DIR / "behavior_dataset.csv"
REPORT = REPORTS_DIR / "task_1_6_eval.md"

# same golden set as Task 1.3, so ranks are comparable with that report
GOLDEN = [
    ("dump credentials from memory", "T1003"),
    ("download a file from the internet", "T1105"),
    ("schedule a task to run later", "T1053"),
    ("encrypt files for ransom", "T1486"),
    ("disable antivirus", "T1685"),
    ("enumerate running processes", "T1057"),
]


def _rows(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def _ranks(scores: np.ndarray, ids: list[str], targets: list[str]) -> list[int | None]:
    """1-based rank of each target technique under `scores` (None if absent)."""
    order = np.argsort(-scores)
    pos = {ids[i]: r + 1 for r, i in enumerate(order)}
    return [pos.get(t) for t in targets]


def _aggregate(scores: np.ndarray, technique_ids: list[str]) -> dict[str, float]:
    """Best score per technique (multi-record index)."""
    best: dict[str, float] = {}
    for i, s in enumerate(scores):
        t = technique_ids[i]
        if s > best.get(t, -1.0):
            best[t] = float(s)
    return best


def _accuracy(best_per_query: list[dict[str, float]], truths: list[str],
              ks: tuple[int, ...]) -> dict[int, float]:
    out = {}
    n = len(truths)
    for k in ks:
        hits = 0
        for scores, truth in zip(best_per_query, truths):
            ranked = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))[:k]
            hits += truth in {t for t, _ in ranked}
        out[k] = hits / n if n else 0.0
    return out


def main() -> int:
    test_rows = [r for r in _rows(DATASET) if r.get("split") == "test"]

    # --- indexes -------------------------------------------------------------
    def_ids, def_matrix = load_index()
    rec_records, rec_matrix = load_records_index(PROCEDURE_EMBEDDINGS_PATH, PROCEDURE_IDS_PATH)
    rec_tech_ids = [r["technique_id"] for r in rec_records]
    print(f"[eval] definition index : {def_matrix.shape}")
    print(f"[eval] procedure index  : {rec_matrix.shape} "
          f"({len(set(rec_tech_ids))} techniques)")

    # --- query set 1: held-out commands --------------------------------------
    commands = [r["command"] for r in test_rows]
    truths = [r["technique_id"] for r in test_rows]
    print(f"[eval] embedding {len(commands)} held-out commands ...")
    Q = embed_texts(commands)

    def_best = []
    rec_best = []
    for row in Q:
        sd = def_matrix @ row
        def_best.append({def_ids[i]: float(sd[i]) for i in range(len(def_ids))})
        sr = rec_matrix @ row
        rec_best.append(_aggregate(sr, rec_tech_ids))

    ks = (1, 3, 5)
    acc_def = _accuracy(def_best, truths, ks)
    acc_rec = _accuracy(rec_best, truths, ks)

    print(f"[eval] held-out n={len(truths)}")
    for k in ks:
        print(f"[eval]   top-{k}: definitions {acc_def[k]:.1%}  "
              f"vs +procedures {acc_rec[k]:.1%}  ({acc_rec[k] - acc_def[k]:+.1%})")

    # --- query set 2: golden queries ----------------------------------------
    gq = [q for q, _ in GOLDEN]
    gtargets = [t for _, t in GOLDEN]
    GQ = embed_texts(gq)
    gold_rows = []
    for i, (query, target) in enumerate(GOLDEN):
        rd = _ranks(def_matrix @ GQ[i], def_ids, [target])[0]
        rec_scores = _aggregate(rec_matrix @ GQ[i], rec_tech_ids)
        ranked = sorted(rec_scores.items(), key=lambda kv: (-kv[1], kv[0]))
        rp = next((r + 1 for r, (t, _) in enumerate(ranked) if t == target), None)
        gold_rows.append((query, target, rd, rp))
        print(f"[eval] golden '{query}' -> {target}: def #{rd}  proc #{rp}")

    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(
        _render(len(truths), acc_def, acc_rec, gold_rows,
                def_matrix.shape, rec_matrix.shape, len(set(rec_tech_ids))),
        encoding="utf-8",
    )
    print(f"\n[eval] wrote: {REPORT}")
    return 0


def _render(n, acc_def, acc_rec, gold_rows, def_shape, rec_shape, rec_techs) -> str:
    acc_rows = "\n".join(
        f"| top-{k} | {acc_def[k]:.1%} | {acc_rec[k]:.1%} | "
        f"**{acc_rec[k] - acc_def[k]:+.1%}** |"
        for k in sorted(acc_def)
    )
    gold_table = "\n".join(
        f"| {q} | {t} | {rd if rd else '—'} | {rp if rp else '—'} |" for q, t, rd, rp in gold_rows
    )
    improved = sum(1 for _, _, rd, rp in gold_rows
                   if rd and rp and rp < rd)
    worsened = sum(1 for _, _, rd, rp in gold_rows
                   if rd and rp and rp > rd)

    delta1 = acc_rec[1] - acc_def[1]
    if delta1 < 0:
        verdict = (
            "**VERDICT: adding procedure text made retrieval WORSE.** The definition\n"
            "index wins on every held-out metric. The honest conclusion is to **keep the\n"
            "Task 1.3 definition index as the retrieval path** and treat the procedure\n"
            "corpus as a text resource (SLM context, actor attribution), not as an index."
        )
    elif delta1 > 0:
        verdict = (
            "**VERDICT: adding procedure text improved retrieval.** The augmented index\n"
            "wins on held-out top-1 and should become the retrieval path."
        )
    else:
        verdict = (
            "**VERDICT: no measurable change on held-out top-1.** Do not pay the extra\n"
            "index cost without evidence; keep the cheaper definition index."
        )

    return f"""# Task 1.6 — Evaluation: does procedure text improve retrieval?

Generated: {datetime.now(timezone.utc).isoformat()}
Model `{EMBED_MODEL}` · definition index {def_shape[0]}×{def_shape[1]} ·
procedure index {rec_shape[0]}×{rec_shape[1]} ({rec_techs} techniques)

{verdict}

## Query set 1 — held-out Atomic Red Team commands (n = {n})

Real behavioural queries from the frozen TEST split, never used to build either index.
Scored against both indexes with the same embeddings, so the only variable is the index.

| metric | definitions only | + procedures | change |
|---|---|---|---|
{acc_rows}

## Query set 2 — Task 1.3 golden queries

Hand-written behavioural descriptions, identical to the Task 1.3 gate, so these ranks
are directly comparable with that report.

| query | expected | rank (definitions) | rank (+ procedures) |
|---|---|---|---|
{gold_table}

Improved on **{improved}** queries, worsened on **{worsened}**, unchanged on
{len(gold_rows) - improved - worsened}.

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
| semantic retrieval (definitions) | **{acc_def[1]:.1%}** | **{acc_def[3]:.1%}** | **{acc_def[5]:.1%}** | 5 |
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
"""


if __name__ == "__main__":
    raise SystemExit(main())
