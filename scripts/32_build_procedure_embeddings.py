"""Task 1.6 — build the procedure-augmented semantic index.

Task 1.3 embedded ONE vector per technique (name + definition). Task 1.5 recovered
18,452 procedure descriptions — prose describing HOW actors actually used each
technique. This builds a multi-record index: every technique contributes its definition
vector PLUS up to N procedure vectors, and retrieval scores a technique by its
best-matching vector.

Usage:  python scripts/32_build_procedure_embeddings.py
"""

from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR, REPORTS_DIR  # noqa: E402
from gnsr.kg.parse_attack import procedure_texts, technique_embedding_texts  # noqa: E402
from gnsr.kg.semantic_search import (  # noqa: E402
    EMBED_MODEL,
    PROCEDURE_CHAR_LIMIT,
    PROCEDURE_EMBEDDINGS_PATH,
    PROCEDURE_IDS_PATH,
    PROCEDURE_MAX_PER_TECHNIQUE,
    build_records_index,
    procedure_index_records,
    save_records_index,
    technique_index_records,
)

REPORT = REPORTS_DIR / "task_1_6_report.md"


def main() -> int:
    techniques = technique_embedding_texts()
    procs = procedure_texts()

    defs = technique_index_records(techniques)
    proc_entries = procedure_index_records(procs)

    records = defs + proc_entries
    print(f"[1.6] definitions : {len(defs)}")
    print(f"[1.6] procedures  : {len(proc_entries)} "
          f"(capped at {PROCEDURE_MAX_PER_TECHNIQUE}/technique, {PROCEDURE_CHAR_LIMIT} chars)")
    print(f"[1.6] total       : {len(records)} entries "
          f"covering {len({r['technique_id'] for r in records})} techniques")
    print(f"[1.6] embedding via {EMBED_MODEL} ...")

    matrix = build_records_index(records)
    save_records_index(records, matrix, EMBED_MODEL,
                       PROCEDURE_EMBEDDINGS_PATH, PROCEDURE_IDS_PATH)

    covered = len({r["technique_id"] for r in records})
    proc_covered = len({r["technique_id"] for r in proc_entries})
    print(f"[1.6] index shape : {matrix.shape}")
    print(f"[1.6] coverage    : {covered} techniques "
          f"(definitions only: {len(defs)}; +procedures: {proc_covered})")
    print(f"[1.6] wrote: {PROCEDURE_EMBEDDINGS_PATH.name}, {PROCEDURE_IDS_PATH.name}")

    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(_render(len(defs), proc_entries, records, matrix), encoding="utf-8")
    print(f"[1.6] wrote: {REPORT}")
    return 0


def _render(n_defs, proc_entries, records, matrix) -> str:
    covered = len({r["technique_id"] for r in records})
    proc_covered = len({r["technique_id"] for r in proc_entries})
    kinds = {}
    for r in records:
        kinds[r["kind"]] = kinds.get(r["kind"], 0) + 1
    kind_rows = "\n".join(f"| `{k}` | {v:,} |" for k, v in sorted(kinds.items()))

    return f"""# Task 1.6 — Procedure-Augmented Semantic Index

Generated: {datetime.now(timezone.utc).isoformat()}
Model: `{EMBED_MODEL}` · index shape: **{matrix.shape[0]:,} × {matrix.shape[1]}**

## What changed

Task 1.3 embedded **one vector per technique** — its name plus its ATT&CK definition.
That is *definitional* text: it says what a technique IS. A honeypot observes what an
attacker DOES, so the natural retrieval corpus is behavioural.

Task 1.5 recovered **18,452 procedure descriptions** from the `uses` relationships —
prose describing how a specific actor or tool used a specific technique. This index adds
them.

| entry kind | count |
|---|---|
{kind_rows}

| metric | value |
|---|---|
| techniques covered | **{covered}** |
| of which via procedures | **{proc_covered}** |
| cap per technique | {PROCEDURE_MAX_PER_TECHNIQUE} procedures |
| per-procedure truncation | {PROCEDURE_CHAR_LIMIT} chars |

## Why one technique now owns many vectors

A single averaged vector per technique would blur 8+ distinct procedures into a mush
that matches nothing well. Instead the ids list is no longer unique and a technique is
scored by its **best-matching vector** (`technique_scores`). Retrieval asks "is there
ANY documented procedure that looks like this command?", which is the question a
honeypot actually has.

## Why the cap is a feature, not a shortcut

Capping at {PROCEDURE_MAX_PER_TECHNIQUE} per technique is deliberate. The index's job is
**coverage across techniques**, not volume: a technique with hundreds of procedures would
otherwise flood the ranking with near-duplicates that all resolve to the same answer, and
would crowd out rarer techniques. Selection is deterministic (first N by source id) so the
index is reproducible.

## Coverage gain

| corpus | techniques |
|---|---|
| Atomic Red Team behaviour records | 344 |
| ATT&CK procedure descriptions | **{proc_covered}** |
| definitions (Task 1.3) | {n_defs} |

The procedure corpus covers **{proc_covered}** techniques against **344** with Atomic
tests — roughly **{proc_covered / 344:.1f}x** the behavioural coverage. It does not
replace the labelled behaviour dataset (procedures carry no command strings to classify),
but it materially widens what the semantic layer can recognise.

## Notes

- The procedure prose is read from the pinned raw bundle, not duplicated into
  `data/processed/`; only the vectors are stored (`*.npz`, gitignored).
- Whether this actually improves retrieval is measured in
  `scripts/33_eval_procedure_retrieval.py` — the index is not assumed to be better.
"""


if __name__ == "__main__":
    raise SystemExit(main())
