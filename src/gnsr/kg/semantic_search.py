"""Task 1.3 — semantic search over the ATT&CK techniques via local embeddings.

Uses a local embedding model served by Ollama (`bge-m3` by default). We embed the
name + full description of every active technique, L2-normalise, and retrieve by
cosine similarity. This is the "semantic retrieval from the knowledge graph" the
scope asks for, and it is the baseline that the Phase 3 SLM will be compared against.

Why Ollama and not sentence-transformers: the models are already pulled locally and
it avoids a torch/CUDA dependency entirely.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import numpy as np
import requests

from ..common.paths import PROCESSED_DIR

OLLAMA_HOST = os.getenv("OLLAMA_HOST", "http://127.0.0.1:11434")
EMBED_MODEL = os.getenv("EMBED_MODEL", "bge-m3")

EMBEDDINGS_PATH = PROCESSED_DIR / "technique_embeddings.npz"
IDS_PATH = PROCESSED_DIR / "technique_embedding_ids.json"

_BATCH = 32

_SESSION: requests.Session | None = None


def _session() -> requests.Session:
    """A reused connection pool, deliberately bypassing the environment.

    Two measured costs are removed here. (1) A fresh ``requests.post`` per call
    re-resolves and re-connects every time. (2) On Windows ``localhost`` resolves to
    ``::1`` first while Ollama binds IPv4 only, so the default host cost **2130 ms per
    call** against **69 ms** over ``127.0.0.1`` -- a 30x penalty paid on every query.
    ``trust_env=False`` also keeps a system proxy from intercepting a loopback call.
    """
    global _SESSION
    if _SESSION is None:
        _SESSION = requests.Session()
        _SESSION.trust_env = False
    return _SESSION


def embed_texts(
    texts: list[str],
    model: str = EMBED_MODEL,
    host: str = OLLAMA_HOST,
    batch_size: int = _BATCH,
) -> np.ndarray:
    """Embed `texts` via Ollama, returning an L2-normalised (n, d) float32 array."""
    vectors: list[list[float]] = []
    session = _session()
    for i in range(0, len(texts), batch_size):
        chunk = texts[i : i + batch_size]
        resp = session.post(
            f"{host}/api/embed",
            json={"model": model, "input": chunk},
            timeout=300,
        )
        resp.raise_for_status()
        vectors.extend(resp.json()["embeddings"])
    arr = np.asarray(vectors, dtype=np.float32)
    norms = np.linalg.norm(arr, axis=1, keepdims=True)
    norms[norms == 0] = 1.0
    return arr / norms


def build_index(records: list[dict], model: str = EMBED_MODEL) -> tuple[list[str], np.ndarray]:
    ids = [r["attack_id"] for r in records]
    matrix = embed_texts([r["text"] for r in records], model=model)
    return ids, matrix


def save_index(ids: list[str], matrix: np.ndarray, meta: dict | None = None) -> None:
    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(EMBEDDINGS_PATH, matrix=matrix)
    IDS_PATH.write_text(
        json.dumps({"ids": ids, "dim": int(matrix.shape[1]), "model": meta.get("model") if meta else None,
                    "count": len(ids)}, indent=2) + "\n",
        encoding="utf-8",
    )


def load_index() -> tuple[list[str], np.ndarray]:
    payload = json.loads(IDS_PATH.read_text(encoding="utf-8"))
    matrix = np.load(EMBEDDINGS_PATH)["matrix"]
    return payload["ids"], matrix


def search(
    query: str,
    ids: list[str],
    matrix: np.ndarray,
    top_k: int = 5,
    model: str = EMBED_MODEL,
) -> list[tuple[str, float]]:
    """Return the top-k (attack_id, cosine_similarity) for `query`."""
    q = embed_texts([query], model=model)[0]
    scores = matrix @ q  # both sides are L2-normalised -> dot product == cosine
    order = np.argsort(-scores)[:top_k]
    return [(ids[i], float(scores[i])) for i in order]


# ===========================================================================
# Task 1.6 — a multi-record index, so one technique can own MANY vectors
# ===========================================================================
# Task 1.3 embedded exactly one vector per technique (its name + definition). Task 1.5
# recovered 18,452 procedure descriptions — prose describing HOW actors actually used
# each technique — which is behavioural text, much closer to what a honeypot observes.
#
# Indexing procedures means the ids list is no longer unique: a technique contributes
# one definition vector plus N procedure vectors. Retrieval therefore scores a technique
# by its BEST-matching vector rather than by a single diluted average.

PROCEDURE_EMBEDDINGS_PATH = PROCESSED_DIR / "procedure_embeddings.npz"
PROCEDURE_IDS_PATH = PROCESSED_DIR / "procedure_embedding_ids.json"

# Cap per technique. The point of the index is COVERAGE across techniques, not volume:
# a technique with 400 procedures would otherwise swamp the ranking with near-duplicates
# that all resolve to the same answer. Capping also balances the per-technique
# representation, which is what a retrieval index wants.
PROCEDURE_MAX_PER_TECHNIQUE = 8
PROCEDURE_CHAR_LIMIT = 800


def procedure_index_records(
    procedures: list[dict],
    max_per_technique: int = PROCEDURE_MAX_PER_TECHNIQUE,
    char_limit: int = PROCEDURE_CHAR_LIMIT,
) -> list[dict]:
    """Turn `procedure_texts()` output into index entries, capped and deterministic.

    Only attack-pattern targets are used (a `uses` edge can also point at software).
    Selection is deterministic — first N by source id — so the index is reproducible.
    """
    by_tech: dict[str, list[dict]] = {}
    for p in procedures:
        if p.get("target_type") != "attack-pattern" or not p.get("target_attack_id"):
            continue
        by_tech.setdefault(p["target_attack_id"], []).append(p)

    entries: list[dict] = []
    for tech in sorted(by_tech):
        chosen = sorted(by_tech[tech], key=lambda p: (p.get("source_attack_id") or ""))[
            :max_per_technique
        ]
        for p in chosen:
            text = (p["text"] or "").strip()[:char_limit]
            if not text:
                continue
            entries.append(
                {
                    "technique_id": tech,
                    "kind": "procedure",
                    "source": p.get("source_attack_id"),
                    "text": text,
                }
            )
    return entries


def technique_index_records(techniques: list[dict]) -> list[dict]:
    """Definition entries in the same shape, so both kinds can share one index."""
    return [
        {"technique_id": t["attack_id"], "kind": "definition",
         "source": "mitre-attack", "text": t["text"]}
        for t in techniques
    ]


def build_records_index(records: list[dict], model: str = EMBED_MODEL) -> np.ndarray:
    """Embed index entries. Returns the (n, d) L2-normalised matrix."""
    return embed_texts([r["text"] for r in records], model=model)


def save_records_index(records: list[dict], matrix: np.ndarray, model: str,
                       path: Path, ids_path: Path) -> None:
    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(path, matrix=matrix)
    ids_path.write_text(
        json.dumps(
            {
                "records": records,
                "dim": int(matrix.shape[1]),
                "model": model,
                "count": len(records),
                "distinct_techniques": len({r["technique_id"] for r in records}),
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )


def load_records_index(path: Path, ids_path: Path) -> tuple[list[dict], np.ndarray]:
    payload = json.loads(ids_path.read_text(encoding="utf-8"))
    matrix = np.load(path)["matrix"]
    return payload["records"], matrix


def search_records(query: str, records: list[dict], matrix: np.ndarray,
                   top_k: int = 5, model: str = EMBED_MODEL) -> list[tuple[dict, float]]:
    """Top-k index ENTRIES (a technique may appear more than once)."""
    q = embed_texts([query], model=model)[0]
    scores = matrix @ q
    order = np.argsort(-scores)[:top_k]
    return [(records[i], float(scores[i])) for i in order]


def technique_scores(query: str, records: list[dict], matrix: np.ndarray,
                     model: str = EMBED_MODEL) -> dict[str, float]:
    """Best score per technique — the point of a multi-record index."""
    q = embed_texts([query], model=model)[0]
    scores = matrix @ q
    best: dict[str, float] = {}
    for i, s in enumerate(scores):
        tid = records[i]["technique_id"]
        if s > best.get(tid, -1.0):
            best[tid] = float(s)
    return best


def rank_from_scores(scores: dict[str, float]) -> list[tuple[str, float]]:
    return sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))
