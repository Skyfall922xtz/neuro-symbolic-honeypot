"""Task 4.7 — uncertainty calibration of the candidate-confidence signals.

WHY THIS EXISTS
---------------
Every Phase 4 metric to date scores a *point* classifier: top-1 accuracy, recall@K,
macro F1. On those, the rough/fuzzy granular layer loses to semantic retrieval (11.1% vs
23.1% top-1, Task 4.3), and the project's central claim — that Granular Computing gives an
*explicit mechanism for reasoning over uncertain attacker behaviour* — is left unmeasured.

Accuracy is the wrong instrument for that claim. A layer whose job is to say "these are the
possible TTPs and this is how sure I am" should be judged on whether its stated confidence
**means something**. A method can be less accurate and better calibrated; a point
classifier with softmax scores is typically confident and wrong.

So this module measures calibration:

* **Reliability / ECE / MCE** — when the layer says 0.8, is it right 80% of the time?
* **Brier score** — a proper scoring rule over the full confidence, not just the top label.
* **Risk–coverage** — if the honeypot only acts on its most confident fraction, what is its
  accuracy? This is the operationally relevant curve for a deception system: an honest
  "ambiguous" verdict should let the honeypot abstain cheaply.
* **Containment vs stated uncertainty** — does a wider reported boundary actually predict
  that the true technique falls outside the candidate set?

All functions are plain Python with no numpy dependency, so they are directly unit-testable
and the arithmetic is auditable.
"""

from __future__ import annotations

import random
from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True)
class ReliabilityBin:
    """One equal-width confidence bin."""

    lo: float
    hi: float
    count: int
    mean_confidence: float
    accuracy: float

    @property
    def gap(self) -> float:
        """Signed calibration gap: positive = overconfident."""
        return self.mean_confidence - self.accuracy

    def as_dict(self) -> dict:
        return {
            "range": f"{self.lo:.1f}-{self.hi:.1f}",
            "count": self.count,
            "mean_confidence": round(self.mean_confidence, 4),
            "accuracy": round(self.accuracy, 4),
            "gap": round(self.gap, 4),
        }


def reliability_bins(
    confidences: list[float], correct: list[float], n_bins: int = 10
) -> list[ReliabilityBin]:
    """Equal-width bins over [0, 1]. Empty bins are omitted, not reported as zero."""
    if len(confidences) != len(correct):
        raise ValueError("confidences and correct must have the same length")
    if n_bins < 1:
        raise ValueError("n_bins must be >= 1")
    if not confidences:
        return []

    width = 1.0 / n_bins
    buckets: list[list[int]] = [[] for _ in range(n_bins)]
    for i, conf in enumerate(confidences):
        # Clamp into range; the last bin is closed on the right so conf == 1.0 lands there.
        idx = min(n_bins - 1, max(0, int(conf / width)))
        buckets[idx].append(i)

    out: list[ReliabilityBin] = []
    for b, members in enumerate(buckets):
        if not members:
            continue
        mean_conf = sum(confidences[i] for i in members) / len(members)
        acc = sum(correct[i] for i in members) / len(members)
        out.append(
            ReliabilityBin(
                lo=round(b * width, 6),
                hi=round((b + 1) * width, 6),
                count=len(members),
                mean_confidence=mean_conf,
                accuracy=acc,
            )
        )
    return out


def expected_calibration_error(
    bins: list[ReliabilityBin], total: int | None = None
) -> float:
    """Count-weighted mean absolute gap between confidence and accuracy."""
    if not bins:
        return 0.0
    n = total if total is not None else sum(b.count for b in bins)
    if n <= 0:
        return 0.0
    return sum(b.count * abs(b.gap) for b in bins) / n


def maximum_calibration_error(bins: list[ReliabilityBin]) -> float:
    """The worst single bin — ECE hides a badly miscalibrated tail."""
    return max((abs(b.gap) for b in bins), default=0.0)


def brier_score(confidences: list[float], correct: list[float]) -> float:
    """Mean squared error between the stated confidence and the outcome."""
    if not confidences:
        return 0.0
    if len(confidences) != len(correct):
        raise ValueError("confidences and correct must have the same length")
    return sum((c - y) ** 2 for c, y in zip(confidences, correct)) / len(confidences)


def risk_coverage(
    confidences: list[float], correct: list[float], points: int = 10
) -> tuple[list[dict], float]:
    """Selective-prediction curve: rank by confidence, then trade coverage for accuracy.

    Returns ``(curve, aurc)``. The curve is sampled at ``points`` evenly spaced coverage
    levels plus full coverage; ``aurc`` is the mean risk (1 - accuracy) over every prefix,
    which is the standard area under the risk-coverage curve — lower is better.
    """
    if len(confidences) != len(correct):
        raise ValueError("confidences and correct must have the same length")
    if not confidences:
        return [], 0.0

    order = sorted(range(len(confidences)), key=lambda i: (-confidences[i], i))
    n = len(order)
    running = 0
    risks: list[float] = []
    acc_by_k: list[float] = []
    for k, idx in enumerate(order):
        running += correct[idx]
        acc = running / (k + 1)
        acc_by_k.append(acc)
        risks.append(1.0 - acc)

    levels = sorted({max(1, round(n * (j + 1) / points)) for j in range(points)} | {n})
    curve = [
        {
            "coverage": round(k / n, 4),
            "n": k,
            "accuracy": round(acc_by_k[k - 1], 4),
            "risk": round(risks[k - 1], 4),
        }
        for k in levels
    ]
    return curve, sum(risks) / n


def selective_accuracy(
    confidences: list[float], correct: list[float], coverage: float
) -> float:
    """Top-1 accuracy over the most-confident ``coverage`` fraction."""
    if not confidences or not 0 < coverage <= 1:
        return 0.0
    k = max(1, round(len(confidences) * coverage))
    order = sorted(range(len(confidences)), key=lambda i: (-confidences[i], i))[:k]
    return sum(correct[i] for i in order) / k


def containment_by_candidate_size(
    sizes: list[int], contained: list[float]
) -> list[dict]:
    """Does a wider stated boundary predict losing the true technique?

    Groups observations by the size of the reported candidate set and reports containment
    per group. A layer whose uncertainty is meaningful should show containment falling as
    the candidate set grows relative to the label space — otherwise the boundary width is
    decorative.
    """
    if len(sizes) != len(contained):
        raise ValueError("sizes and contained must have the same length")
    if not sizes:
        return []
    buckets: dict[int, list[float]] = {}
    for size, hit in zip(sizes, contained):
        buckets.setdefault(int(size), []).append(hit)
    return [
        {
            "candidate_size": size,
            "count": len(hits),
            "containment": round(sum(hits) / len(hits), 4),
        }
        for size, hits in sorted(buckets.items())
    ]


def summarize(
    confidences: list[float], correct: list[float], n_bins: int = 10
) -> dict:
    """Everything measurable about one confidence signal."""
    bins = reliability_bins(confidences, correct, n_bins=n_bins)
    curve, aurc = risk_coverage(confidences, correct)
    return {
        "n": len(confidences),
        "accuracy": round(sum(correct) / len(correct), 4) if correct else 0.0,
        "mean_confidence": (
            round(sum(confidences) / len(confidences), 4) if confidences else 0.0
        ),
        "ece": round(expected_calibration_error(bins, total=len(confidences)), 4),
        "mce": round(maximum_calibration_error(bins), 4),
        "brier": round(brier_score(confidences, correct), 4),
        "aurc": round(aurc, 4),
        "selective_accuracy_at_0.2": round(selective_accuracy(confidences, correct, 0.2), 4),
        "selective_accuracy_at_0.5": round(selective_accuracy(confidences, correct, 0.5), 4),
        "reliability": [b.as_dict() for b in bins],
        "risk_coverage": curve,
    }


# ---------------------------------------------------------------------------
# Bootstrap confidence intervals
# ---------------------------------------------------------------------------
# A single frozen split yields a point estimate, and a calibration study that reports only
# point estimates invites the objection that a few points of difference are noise. Every
# headline number is therefore paired with a percentile bootstrap interval.
#
# The generator is seeded, so the intervals are reproducible: these numbers are committed
# as evidence and must not drift between runs.

STATISTICS: dict[str, Callable[[list[float], list[float]], float]] = {
    "top1": lambda conf, corr: (sum(corr) / len(corr)) if corr else 0.0,
    "ece": lambda conf, corr: expected_calibration_error(
        reliability_bins(conf, corr), len(conf)
    ),
    "brier": brier_score,
    "aurc": lambda conf, corr: risk_coverage(conf, corr)[1],
}


def _quantile(sorted_values: list[float], q: float) -> float:
    """Linear-interpolation quantile of an already-sorted list."""
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return sorted_values[0]
    pos = q * (len(sorted_values) - 1)
    lo = int(pos)
    hi = min(lo + 1, len(sorted_values) - 1)
    frac = pos - lo
    return sorted_values[lo] * (1 - frac) + sorted_values[hi] * frac


def bootstrap_ci(
    confidences: list[float],
    correct: list[float],
    statistic: Callable[[list[float], list[float]], float],
    *,
    n_resamples: int = 1000,
    seed: int = 42,
    level: float = 0.95,
) -> tuple[float, float]:
    """Percentile bootstrap interval for a paired statistic.

    Resamples observations with replacement, which is the right unit here: the test
    observations are independent records, and the interval answers "how much would this
    number move on a different draw of the same size?".
    """
    if len(confidences) != len(correct):
        raise ValueError("confidences and correct must have the same length")
    n = len(confidences)
    if n == 0:
        return (0.0, 0.0)

    rng = random.Random(seed)
    draws: list[float] = []
    for _ in range(n_resamples):
        idx = [rng.randrange(n) for _ in range(n)]
        draws.append(statistic([confidences[i] for i in idx], [correct[i] for i in idx]))
    draws.sort()
    tail = (1.0 - level) / 2.0
    return (_quantile(draws, tail), _quantile(draws, 1.0 - tail))


def summarize_with_ci(
    confidences: list[float],
    correct: list[float],
    *,
    n_bins: int = 10,
    n_resamples: int = 1000,
    seed: int = 42,
) -> dict:
    """`summarize` plus a 95% bootstrap interval for every headline statistic."""
    out = summarize(confidences, correct, n_bins=n_bins)
    intervals: dict[str, dict] = {}
    for name, statistic in STATISTICS.items():
        lo, hi = bootstrap_ci(confidences, correct, statistic,
                              n_resamples=n_resamples, seed=seed)
        intervals[name] = {"lo": round(lo, 4), "hi": round(hi, 4)}
    out["ci95"] = intervals
    return out
