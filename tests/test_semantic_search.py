"""Tests for Task 1.3 — semantic search.

The index needs Ollama to build; the artifact tests skip if it is absent. The
normalisation test uses a synthetic matrix so it never needs the network.
"""

from __future__ import annotations

import sys
from pathlib import Path

import numpy as np
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.kg.semantic_search import EMBEDDINGS_PATH, IDS_PATH, load_index  # noqa: E402


def _has_index() -> bool:
    return IDS_PATH.exists() and EMBEDDINGS_PATH.exists()


@pytest.fixture(scope="module")
def index():
    if not _has_index():
        pytest.skip("embedding index not built; run scripts/09_build_embeddings.py")
    return load_index()


def test_index_is_normalised(index) -> None:
    ids, matrix = index
    norms = np.linalg.norm(matrix, axis=1)
    assert np.allclose(norms, 1.0, atol=1e-4)


def test_index_rows_match_ids(index) -> None:
    ids, matrix = index
    assert matrix.shape[0] == len(ids)
    assert len(set(ids)) == len(ids)


def test_dot_product_is_cosine_on_normalised_vectors() -> None:
    rng = np.random.default_rng(0)
    m = rng.normal(size=(5, 8)).astype(np.float32)
    m /= np.linalg.norm(m, axis=1, keepdims=True)
    q = m[0]
    sims = m @ q
    assert np.isclose(sims[0], 1.0, atol=1e-5)      # self-similarity == 1
    assert np.all(sims <= 1.0 + 1e-6)
