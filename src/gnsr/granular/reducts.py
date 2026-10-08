"""Phase 2 / Task 2.4 — attribute reduction.

Task 2.1 found that the 9-attribute condition set has exactly ONE reduct, and it is the
full set: every attribute is indispensable, so classical reducts cannot shrink it.

That is a real result, not a dead end — it means we must ask a different question:
**how much can we drop before discrimination degrades unacceptably?** Two standard answers:

1. **epsilon-approximate reducts** (a.k.a. approximate / beta-reducts): a subset B is an
   epsilon-reduct if `gamma(B, D) >= gamma(C, D) - epsilon`. This trades a bounded amount
   of consistency for a smaller feature set — the pragmatic version of a reduct.
2. **Greedy backward elimination**: repeatedly drop the attribute whose removal costs the
   least gamma, yielding a full curve of (attributes, gamma) so the cost of each drop is
   explicit and inspectable.

We also measure the *practical* cost of reduction with the Task 2.3 machinery — boundary
region size and the share of certain records — because gamma alone can hide a much larger
boundary region.
"""

from __future__ import annotations

from fractions import Fraction
from itertools import combinations

from .fuzzy_sets import membership_table, record_verdicts, verdict_summary
from .rough_sets import gamma, indiscernibility_classes


def evaluate_subset(rows: list[dict], attrs: list[str], decision: str) -> dict:
    """Full quality profile of an attribute subset."""
    memberships = membership_table(rows, attrs, decision)
    vsum = verdict_summary(record_verdicts(rows, memberships))
    return {
        "attrs": list(attrs),
        "n_attrs": len(attrs),
        "granules": len(indiscernibility_classes(rows, attrs)),
        "gamma": gamma(rows, attrs, decision),
        "pct_certain": vsum["pct_certain"],
        "certain": vsum["certain"],
        "ambiguous": vsum["ambiguous"],
    }


def approximate_reducts(rows: list[dict], attrs: list[str], decision: str,
                        epsilon: Fraction, max_attrs: int = 12) -> list[frozenset[str]]:
    """Minimal subsets B with gamma(B, D) >= gamma(C, D) - epsilon.

    Exhaustive over subsets; guarded because 2^n grows fast.
    """
    attrs = list(attrs)
    if len(attrs) > max_attrs:
        raise ValueError(f"refusing exhaustive search over {len(attrs)} attributes")

    full = gamma(rows, attrs, decision)
    target = full - epsilon
    found: list[frozenset[str]] = []
    for k in range(1, len(attrs) + 1):
        for combo in combinations(attrs, k):
            cand = frozenset(combo)
            if any(r <= cand for r in found):   # already covered by a smaller reduct
                continue
            if gamma(rows, combo, decision) >= target:
                found.append(cand)
    return sorted(found, key=lambda s: (len(s), sorted(s)))


def backward_elimination(rows: list[dict], attrs: list[str], decision: str) -> list[dict]:
    """Greedily drop the attribute whose removal costs the least gamma.

    Returns the full curve, starting at the complete set. Ties are broken by attribute
    name so the result is deterministic.
    """
    current = list(attrs)
    curve = [{"removed": None, **evaluate_subset(rows, current, decision)}]
    while len(current) > 1:
        best_attr, best_gamma = None, None
        for a in current:
            rest = [x for x in current if x != a]
            g = gamma(rows, rest, decision)
            if best_gamma is None or g > best_gamma or (g == best_gamma and a < best_attr):
                best_attr, best_gamma = a, g
        current = [x for x in current if x != best_attr]
        curve.append({"removed": best_attr, **evaluate_subset(rows, current, decision)})
    return curve


def attribute_ranking(rows: list[dict], attrs: list[str], decision: str) -> list[dict]:
    """Rank attributes by drop-one significance (largest loss first)."""
    base = gamma(rows, attrs, decision)
    out = []
    for a in attrs:
        rest = [x for x in attrs if x != a]
        loss = base - gamma(rows, rest, decision)
        out.append({"attribute": a, "gamma_loss": loss, "gamma_loss_float": float(loss)})
    out.sort(key=lambda r: (-r["gamma_loss"], r["attribute"]))
    return out


def best_subset_by_size(rows: list[dict], attrs: list[str], decision: str,
                        max_attrs: int = 12) -> list[dict]:
    """For every subset size k, the subset that maximises gamma.

    This is the definitive answer to "how small can we go": it is the *upper bound* on
    what any subset of that size can achieve, so no cleverer search can beat it. Greedy
    backward elimination only samples one path; this enumerates all of them.
    """
    attrs = list(attrs)
    if len(attrs) > max_attrs:
        raise ValueError(f"refusing exhaustive search over {len(attrs)} attributes")

    full = gamma(rows, attrs, decision)
    out = []
    for k in range(1, len(attrs) + 1):
        best_attrs: list[str] | None = None
        best_gamma: Fraction | None = None
        for combo in combinations(attrs, k):
            g = gamma(rows, combo, decision)
            if best_gamma is None or g > best_gamma or (g == best_gamma and sorted(combo) < best_attrs):
                best_attrs, best_gamma = sorted(combo), g
        out.append({
            "size": k,
            "attrs": best_attrs,
            "gamma": best_gamma,
            "gamma_float": float(best_gamma),
            "gamma_loss": full - best_gamma,
            "gamma_loss_float": float(full - best_gamma),
        })
    return out
