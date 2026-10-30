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
    # The exception TYPE of the most recent failure, cleared on the next success. Carried so
    # a turn can say WHY the arm did not contribute, instead of reporting the same
    # `semantic_used=False` a deliberately disabled arm reports.
    last_error: str | None = field(default=None, repr=False)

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
        """False once a query has failed — the caller can stop asking.

        Kept for callers that want a cheap pre-check, but it must NOT be the gate on the
        only path that can clear the failure: `healthy` is False exactly when `scores`
        would be the thing to reset it, so a session that gated on this was granular-only
        permanently after ONE transient embedding error, with nothing recorded to say so.
        That is the defect this pair of properties now avoids: `available` gates the call,
        `_failures` records the history.
        """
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
            self.last_error = type(exc).__name__
            LOG.warning(
                "semantic query failed (%s); degrading to granular-only for this command",
                type(exc).__name__,
            )
            return {}
        # A success CLEARS the failure history. Without this, the first transient error was
        # permanent: `healthy` went False, `_fuse` stopped calling, and nothing could ever
        # set it back. The arm was inert for the rest of the session and every turn reported
        # a bare `semantic_used=False`, which is exactly what a deliberately disabled arm
        # reports — a broken instrument indistinguishable from a working one.
        self._failures = 0
        self.last_error = None
        if len(self._cache) < MAX_CACHE:
            self._cache[query] = ranked
        return ranked


# bge-m3 cosine between a short command and technique prose occupies a narrow band.
# Measured over 18 representative honeypot commands (450 scores): min 0.357, p50 0.514,
# max 0.677. Below the floor a match is noise; the ceiling is the strongest observed.
SEMANTIC_FLOOR = 0.35
SEMANTIC_CEILING = 0.70


def normalized(scores: dict[str, float]) -> dict[str, float]:
    """Map raw cosine similarities onto [0, 1] on a fixed, measured scale.

    A granular membership spans the full [0, 1], so the semantic arm has to be put on a
    comparable footing before the two are fused, or the 50/50 split silently becomes
    granular-only.

    A FIXED affine map is used rather than min-max over the retrieved set. Min-max pins
    the top candidate to exactly 1.0 on *every* query regardless of how good the match
    actually is, which made the fused top membership saturate at exactly 0.5 on almost
    every live command and destroyed the confidence signal. Anchoring to the measured
    band preserves both the ordering and the absolute strength of the match.
    """
    if not scores:
        return {}
    span = SEMANTIC_CEILING - SEMANTIC_FLOOR
    return {t: min(1.0, max(0.0, (v - SEMANTIC_FLOOR) / span)) for t, v in scores.items()}
