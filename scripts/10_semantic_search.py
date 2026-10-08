"""Task 1.3 CLI — query the technique embedding index.

Usage:
    python scripts/10_semantic_search.py "dump credentials from memory"
    python scripts/10_semantic_search.py "download a file" --top-k 8
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR  # noqa: E402
from gnsr.kg.semantic_search import load_index, search  # noqa: E402


def _names() -> dict:
    path = PROCESSED_DIR / "attack_entities.json"
    if not path.exists():
        return {}
    ents = json.loads(path.read_text(encoding="utf-8"))
    return {t["attack_id"]: t["name"] for t in ents["techniques"]}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("query")
    ap.add_argument("--top-k", type=int, default=5)
    args = ap.parse_args()

    ids, matrix = load_index()
    names = _names()
    print(f"[search] \"{args.query}\"  (index: {len(ids)} techniques, dim {matrix.shape[1]})")
    for aid, score in search(args.query, ids, matrix, top_k=args.top_k):
        print(f"  {score:.3f}  {aid}  {names.get(aid, '')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
