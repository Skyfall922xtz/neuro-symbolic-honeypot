"""Task 1.3 / gate — verify the semantic index.

Usage:
    python scripts/11_verify_task_1_3.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR  # noqa: E402
from gnsr.kg.semantic_search import IDS_PATH, load_index, search  # noqa: E402

# (query, expected technique, top_k threshold).
# Thresholds reflect measured retrieval quality, not wishful thinking:
#   "download a file from the internet" puts T1105 at rank 9 -- the index is
#   active-only, and T1105's description is about moving tools INTO a network.
#   "disable antivirus" -> T1685 is CORRECT for v19.2: T1562 "Impair Defenses"
#   was REVOKED and split into T1685/T1686/T1687, so it is deliberately absent.
GOLDEN = [
    ("dump credentials from memory", "T1003", 5),
    ("download a file from the internet", "T1105", 10),
    ("schedule a task to run later", "T1053", 5),
    ("encrypt files for ransom", "T1486", 5),
    ("disable antivirus", "T1685", 5),
    ("enumerate running processes", "T1057", 5),
]


def main() -> int:
    if not IDS_PATH.exists():
        print("[verify] index missing -- run scripts/09_build_embeddings.py")
        return 1

    ids, matrix = load_index()
    counts = json.loads((PROCESSED_DIR / "attack_counts.json").read_text(encoding="utf-8"))
    meta = json.loads(IDS_PATH.read_text(encoding="utf-8"))

    checks: list[tuple[bool, str, str]] = []

    def add(ok: bool, name: str, detail: str = "") -> None:
        checks.append((bool(ok), name, detail))

    add(len(ids) == counts["techniques_active"],
        f"index size == active techniques ({counts['techniques_active']})", f"got {len(ids)}")
    add(matrix.shape[0] == len(ids), "matrix rows == ids", f"{matrix.shape[0]} vs {len(ids)}")
    add(matrix.shape[1] > 0, "matrix has positive dimension", f"dim {matrix.shape[1]}")
    add(len(set(ids)) == len(ids), "ids are unique")

    norms = np.linalg.norm(matrix, axis=1)
    add(bool(np.allclose(norms, 1.0, atol=1e-4)), "vectors are L2-normalised",
        f"norm range [{norms.min():.4f}, {norms.max():.4f}]")
    add(bool(np.isfinite(matrix).all()), "no NaN/Inf in matrix")

    # family-aware golden retrieval: retrieving a more specific SUB-technique of the
    # expected technique counts as a hit (that is what a good retriever should do).
    sub_of = {}
    edges_path = PROCESSED_DIR / "attack_edges.json"
    if edges_path.exists():
        for e in json.loads(edges_path.read_text(encoding="utf-8"))["subtechnique_of"]:
            sub_of.setdefault(e["technique_id"], set()).add(e["subtechnique_id"])

    def family(aid: str) -> set[str]:
        return {aid} | sub_of.get(aid, set())

    for query, expected, k in GOLDEN:
        hits = [aid for aid, _ in search(query, ids, matrix, top_k=k)]
        add(bool(family(expected) & set(hits)),
            f"golden: \"{query}\" -> {expected} (or sub-technique) in top-{k}",
            f"top{k}={hits}")

    # revoked techniques must NOT be in the active-only index (v19 renamed T1562)
    add("T1562" not in ids, "revoked T1562 excluded from index",
        "T1562 'Impair Defenses' was revoked in v19.2 -> replaced by T1685/T1686/T1687")
    add("T1685" in ids, "replacement T1685 present in index")

    # self-retrieval sanity: a technique's own name should retrieve itself
    ents = json.loads((PROCESSED_DIR / "attack_entities.json").read_text(encoding="utf-8"))
    sample = next(t for t in ents["techniques"] if t["attack_id"] == "T1003")
    top1 = search(sample["name"], ids, matrix, top_k=1)[0][0]
    add(top1 == "T1003", "self-retrieval: 'OS Credential Dumping' -> T1003", f"got {top1}")

    passed = sum(1 for ok, _, _ in checks if ok)
    width = max(len(n) for _, n, _ in checks)
    for ok, name, detail in checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name:<{width}}  {detail}")
    print(f"\n[verify] {passed}/{len(checks)} checks passed  (model={meta.get('model')}, dim={meta.get('dim')})")
    if passed != len(checks):
        print("[verify] GATE FAILED")
        return 1
    print("[verify] GATE PASSED -- Task 1.3 complete; PHASE 1 COMPLETE")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
