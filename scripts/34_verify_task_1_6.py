"""Task 1.6 / gate — verify the procedure-augmented index and its (negative) evaluation.

This gate deliberately asserts the NEGATIVE result too: the point of Task 1.6 was to
measure whether procedure text helps retrieval, and it does not. A gate that only checked
"the index built" would have let a worse index be adopted by default.

Usage:
    python scripts/34_verify_task_1_6.py
"""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR, REPORTS_DIR  # noqa: E402
from gnsr.kg.parse_attack import procedure_texts, technique_embedding_texts  # noqa: E402
from gnsr.kg.semantic_search import (  # noqa: E402
    PROCEDURE_EMBEDDINGS_PATH,
    PROCEDURE_IDS_PATH,
    PROCEDURE_MAX_PER_TECHNIQUE,
    load_records_index,
    procedure_index_records,
    technique_index_records,
)

EVAL_REPORT = REPORTS_DIR / "task_1_6_eval.md"
BUILD_REPORT = REPORTS_DIR / "task_1_6_report.md"
DATASET = PROCESSED_DIR / "behavior_dataset.csv"


def main() -> int:
    checks: list[tuple[bool, str, str]] = []

    def add(ok: bool, name: str, detail: str = "") -> None:
        checks.append((bool(ok), name, detail))

    # --- index exists and is well-formed -------------------------------------
    add(PROCEDURE_EMBEDDINGS_PATH.exists(), "procedure embedding matrix exists")
    records, matrix = load_records_index(PROCEDURE_EMBEDDINGS_PATH, PROCEDURE_IDS_PATH)
    add(len(records) == matrix.shape[0], "records and matrix rows agree",
        f"{len(records)} vs {matrix.shape[0]}")
    add(all({"technique_id", "kind", "text"} <= set(r) for r in records),
        "every record has technique_id, kind and text")
    kinds = {r["kind"] for r in records}
    add(kinds == {"definition", "procedure"}, "index mixes definitions and procedures", str(kinds))

    # --- cap and coverage ----------------------------------------------------
    per_tech: dict[str, int] = {}
    for r in records:
        if r["kind"] == "procedure":
            per_tech[r["technique_id"]] = per_tech.get(r["technique_id"], 0) + 1
    add(all(v <= PROCEDURE_MAX_PER_TECHNIQUE for v in per_tech.values()),
        f"procedure cap of {PROCEDURE_MAX_PER_TECHNIQUE}/technique respected",
        f"max {max(per_tech.values()) if per_tech else 0}")
    add(len(per_tech) > 500, "procedures cover a large share of techniques",
        f"{len(per_tech)} techniques")

    # --- only attack-pattern targets are indexed -----------------------------
    procs = procedure_texts()
    entries = procedure_index_records(procs)
    add(all(e["technique_id"] for e in entries), "every indexed procedure has a technique id")
    tech_ids = {t["attack_id"] for t in technique_embedding_texts()}
    add({e["technique_id"] for e in entries} <= tech_ids,
        "indexed procedures reference real active techniques")

    # --- determinism ---------------------------------------------------------
    add(procedure_index_records(procs) == entries, "procedure selection is deterministic")

    # --- definition index unchanged (Task 1.3 must not regress) --------------
    defs = technique_index_records(technique_embedding_texts())
    add(len(defs) == 697, "definition entries still cover all 697 active techniques",
        str(len(defs)))

    # --- THE NEGATIVE RESULT IS RECORDED -------------------------------------
    add(EVAL_REPORT.exists() and EVAL_REPORT.stat().st_size > 1000,
        "evaluation report written", EVAL_REPORT.name)
    eval_text = EVAL_REPORT.read_text(encoding="utf-8") if EVAL_REPORT.exists() else ""
    add("VERDICT: adding procedure text made retrieval WORSE" in eval_text,
        "evaluation records the negative result explicitly")
    add("keep the\nTask 1.3 definition index as the retrieval path" in eval_text
        or "keep the Task 1.3 definition index" in eval_text.replace("\n", " "),
        "evaluation states which index the pipeline should use")
    add("Phase 4" in eval_text, "evaluation hands the baseline to Phase 4")
    add(BUILD_REPORT.exists(), "build report written", BUILD_REPORT.name)

    # --- held-out test split is the query source -----------------------------
    with DATASET.open(encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    test_n = sum(1 for r in rows if r.get("split") == "test")
    add(test_n == 416, "held-out query set is the frozen TEST split", f"n={test_n}")
    add("n = 416" in eval_text, "evaluation used the full held-out split")

    passed = sum(1 for ok, _, _ in checks if ok)
    width = max(len(nm) for _, nm, _ in checks)
    for ok, name, detail in checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name:<{width}}  {detail}")
    print(f"\n[verify] {passed}/{len(checks)} checks passed")
    if passed != len(checks):
        print("[verify] GATE FAILED")
        return 1
    print("[verify] GATE PASSED -- Task 1.6 complete (negative result recorded)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
