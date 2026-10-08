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

OLLAMA_HOST = os.getenv("OLLAMA_HOST", "http://localhost:11434")
EMBED_MODEL = os.getenv("EMBED_MODEL", "bge-m3")

EMBEDDINGS_PATH = PROCESSED_DIR / "technique_embeddings.npz"
IDS_PATH = PROCESSED_DIR / "technique_embedding_ids.json"

_BATCH = 32


def embed_texts(
    texts: list[str],
    model: str = EMBED_MODEL,
    host: str = OLLAMA_HOST,
    batch_size: int = _BATCH,
) -> np.ndarray:
    """Embed `texts` via Ollama, returning an L2-normalised (n, d) float32 array."""
    vectors: list[list[float]] = []
    for i in range(0, len(texts), batch_size):
        chunk = texts[i : i + batch_size]
        resp = requests.post(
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
