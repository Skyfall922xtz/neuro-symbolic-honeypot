"""The semantic arm inside the interactive honeypot path.

WHY THIS EXISTS
---------------
Task 4.3 measured the semantic-retrieval arm as the **strongest single signal** in
the whole ablation — 20.9% top-1 open-vocabulary and 23.1% closed-vocabulary,
against 12.7% for the rough/fuzzy granular layer alone. Yet it existed only inside
the offline evaluation harness (`eval/replay.py`), so the live honeypot ran the
*weakest* arm and the project's best-performing component was never exercised by
the demo.

The reason the granular layer is weak on a single command is structural, not a bug:
its 9 condition attributes describe the *shape* of a command (`binary_family`,
`has_path`, `arg_count_bucket`) and cannot see **what** the command targets. So
`cat /etc/shadow` and `cat readme.txt` are the same vector, and the layer honestly
reports "ambiguous". Embeddings see the text, which is exactly the missing signal.

DESIGN
------
Optional by construction. If the procedure index is absent, or Ollama is not
running, ``available`` is False and the caller degrades to granular-only. A
honeypot must not depend on a model server to answer a command.

Scores are **best-per-technique** over the Task 1.5/1.6 multi-record index
(technique definitions plus capped procedure prose), matching the offline arm.
Queries are memoised so a repeated command never re-embeds.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path

LOG = logging.getLogger(__name__)

DEFAULT_TOP_K = 25
MAX_CACHE = 512

PROCEDURE_MATRIX = "procedure_embeddings.npz"
PROCEDURE_IDS = "procedure_embedding_ids.json"
TECHNIQUE_MATRIX = "technique_embeddings.npz"
TECHNIQUE_IDS = "technique_embedding_ids.json"


@dataclass
class SemanticArm:
    """Best-per-technique cosine similarity from a local embedding index."""

    records: list[dict] = field(default_factory=list)
    matrix: object | None = None
    model: str = "bge-m3"
    _cache: dict[str, dict[str, float]] = field(default_factory=dict, repr=False)
    _failures: int = field(default=0, repr=False)

    @classmethod
    def load(cls, processed_dir: Path, *, model: str | None = None) -> "SemanticArm":
        """Load the richest available index; never raises."""
        try:
            from ..kg import semantic_search as ss
        except Exception as exc:  # pragma: no cover - numpy/requests absent
            LOG.info("semantic arm disabled: %s", type(exc).__name__)
            return cls()

        for matrix_name, ids_name in (
            (PROCEDURE_MATRIX, PROCEDURE_IDS),
            (TECHNIQUE_MATRIX, TECHNIQUE_IDS),
        ):
            path = processed_dir / matrix_name
            ids_path = processed_dir / ids_name
            if not (path.is_file() and ids_path.is_file()):
                continue
            try:
                records, matrix = ss.load_records_index(path, ids_path)
            except Exception as exc:  # pragma: no cover - corrupt index
                LOG.warning("semantic index %s unusable (%s)", matrix_name, type(exc).__name__)
                continue
            # The Task 1.3 index stores bare attack ids, not record dicts.
            records = [
                r if isinstance(r, dict) else {"technique_id": r}
                for r in records
            ]
            LOG.info("semantic arm loaded %s (%d records)", matrix_name, len(records))
            return cls(records=records, matrix=matrix, model=model or ss.EMBED_MODEL)

        LOG.info("semantic arm disabled: no embedding index in %s", processed_dir)
        return cls()

    @property
    def available(self) -> bool:
        return self.matrix is not None and bool(self.records)

    @property
    def healthy(self) -> bool:
        """False once a query has failed — the caller can stop asking."""
        return self.available and self._failures == 0

    def scores(self, query: str, top_k: int = DEFAULT_TOP_K) -> dict[str, float]:
        """Top-k technique_id -> cosine. Returns {} on any failure (never raises)."""
        if not self.available:
            return {}
        if query in self._cache:
            return self._cache[query]
        try:
            from ..kg import semantic_search as ss

            best = ss.technique_scores(query, self.records, self.matrix, model=self.model)
            ranked = dict(ss.rank_from_scores(best)[:top_k])
        except Exception as exc:  # Ollama down, model missing, dim mismatch
            self._failures += 1
            LOG.warning(
                "semantic query failed (%s); degrading to granular-only for this session",
                type(exc).__name__,
            )
            return {}
        if len(self._cache) < MAX_CACHE:
            self._cache[query] = ranked
        return ranked


def normalized(scores: dict[str, float]) -> dict[str, float]:
    """Min-max rescale the retrieved set to [0, 1].

    bge-m3 cosines between a short command and technique prose occupy a narrow
    band (roughly 0.4-0.8), while a granular membership spans the full [0, 1]. Fusing
    them raw would make the semantic arm look uniformly weak and the 50/50 split
    would silently become a granular-only split. Rescaling over the retrieved set
    puts the two signals on the footing the fusion assumes.

    A single-candidate or flat retrieval carries no ordering information, so it is
    returned as a uniform 1.0 rather than being inflated to a false certainty.
    """
    if not scores:
        return {}
    lo = min(scores.values())
    hi = max(scores.values())
    if hi <= lo:
        return {t: 1.0 for t in scores}
    return {t: (v - lo) / (hi - lo) for t, v in scores.items()}
