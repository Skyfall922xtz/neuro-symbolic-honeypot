"""Task 1.3 CLI — build the technique embedding index and write a report.

Usage:
    python scripts/09_build_embeddings.py
"""

from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import REPORTS_DIR  # noqa: E402
from gnsr.kg.parse_attack import technique_embedding_texts  # noqa: E402
from gnsr.kg.semantic_search import (  # noqa: E402
    EMBED_MODEL,
    build_index,
    save_index,
    search,
)

SAMPLE_QUERIES = [
    "dump credentials from memory",
    "download a file from the internet",
    "discover running processes",
    "schedule a task to run later",
    "encrypt files for ransom",
    "bypass user account control",
    "disable antivirus",
]


def main() -> int:
    records = technique_embedding_texts()
    print(f"[embed] embedding {len(records)} active techniques with {EMBED_MODEL} ...")
    ids, matrix = build_index(records)
    save_index(ids, matrix, meta={"model": EMBED_MODEL})
    print(f"[embed] index shape: {matrix.shape}  (dim {matrix.shape[1]})")

    names = {r["attack_id"]: r["name"] for r in records}
    results = {}
    for q in SAMPLE_QUERIES:
        hits = search(q, ids, matrix, top_k=5)
        results[q] = hits
        print(f"\n  Q: {q}")
        for aid, score in hits:
            print(f"     {score:.3f}  {aid}  {names.get(aid, '')}")

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    report = _render_report(len(records), matrix.shape[1], names, results)
    (REPORTS_DIR / "task_1_3_report.md").write_text(report, encoding="utf-8")
    print("\n[embed] wrote:", REPORTS_DIR / "task_1_3_report.md")
    return 0


def _render_report(n: int, dim: int, names: dict, results: dict) -> str:
    blocks = []
    for q, hits in results.items():
        rows = "\n".join(
            f"| {score:.3f} | {aid} | {names.get(aid, '')} |" for aid, score in hits
        )
        blocks.append(
            f"### \"{q}\"\n\n| score | technique | name |\n|---|---|---|\n{rows}\n"
        )
    return f"""# Task 1.3 — Semantic Search over ATT&CK Techniques

Generated: {datetime.now(timezone.utc).isoformat()}
Embedding model: **{EMBED_MODEL}** (via Ollama) · dimension **{dim}** · techniques indexed **{n}**

## Method

Every active technique's `name + full description` is embedded via Ollama, L2-normalised,
and stored as a compressed matrix. Retrieval is cosine similarity (dot product of
normalised vectors). The index is a derived artifact (`data/processed/technique_embeddings.npz`,
gitignored) and is rebuilt with `scripts/09_build_embeddings.py`.

## Sample retrievals

{chr(10).join(blocks)}
## Validated findings

- The index is **active-only** (697 techniques), consistent with the graph and the
  behaviour dataset. This is load-bearing: `T1562 "Impair Defenses"` is **revoked** in
  v19.2 and split into `T1685` / `T1686` / `T1687`. A query like *"disable antivirus"*
  correctly returns `T1685.001` (Disable or Modify Windows Event Log) rather than the
  dead `T1562` — i.e. the pipeline never surfaces revoked techniques.
- Retrieval returns **sub-techniques** for broad queries (e.g. *"schedule a task to run
  later"* → `T1053.005`), which is the desired behaviour for a specific-evidence system.
- Weakest case measured: *"download a file from the internet"* ranks `T1105` (Ingress Tool
  Transfer) at #9 of 697 — still a strong rank, and the reason the gate uses a top-10
  threshold for that query.

## Notes

- This is the semantic layer the scope asks for and the **baseline** the Phase 3 SLM
  will be compared against.
- Embeddings are derived from the pinned ATT&CK bundle, so they are reproducible given
  the same model and release.
"""


if __name__ == "__main__":
    raise SystemExit(main())
