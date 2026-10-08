"""Phase 2 — Rough Set core (Pawlak).

This is the thesis-critical module: it turns a decision table (discrete condition
attributes -> a decision attribute) into the granular structures the project claims
as its contribution.

Definitions used (Pawlak 1982):
    U                  universe of objects (rows)
    C                  condition attributes
    D                  decision attribute
    IND(B)             indiscernibility relation over B subset of C: two objects are
                       indiscernible iff they agree on every attribute in B
    [x]_B              equivalence class of x under IND(B)
    lower approximation  B_*(X) = { x : [x]_B subset of X }        -- certain
    upper approximation  B^*(X) = { x : [x]_B intersects X }       -- possible
    boundary region      BN_B(X) = B^*(X) - B_*(X)                 -- uncertain
    positive region      POS_B(D) = union over decision values of B_*(X)
    gamma(B, D)          |POS_B(D)| / |U|                          -- dependency degree
    reduct               minimal B subset of C with gamma(B, D) == gamma(C, D)
    core                 intersection of all reducts

Gamma is compared with `fractions.Fraction` so reduct detection is EXACT, not a
floating-point near-miss.
"""

from __future__ import annotations

from collections import defaultdict
from fractions import Fraction
from itertools import combinations
from typing import Hashable, Iterable, Sequence


def _key(row: dict, attrs: Sequence[str]) -> tuple:
    return tuple(row[a] for a in attrs)


def indiscernibility_classes(rows: Sequence[dict], attrs: Sequence[str]) -> list[list[int]]:
    """Partition row indices into equivalence classes under IND(attrs)."""
    if not attrs:
        return [list(range(len(rows)))] if rows else []
    buckets: dict[tuple, list[int]] = defaultdict(list)
    for i, row in enumerate(rows):
        buckets[_key(row, attrs)].append(i)
    return list(buckets.values())


def decision_values(rows: Sequence[dict], decision: str) -> set[Hashable]:
    return {row[decision] for row in rows}


def lower_approximation(rows: Sequence[dict], attrs: Sequence[str], decision: str,
                        target: Hashable) -> set[int]:
    """Objects whose whole equivalence class has decision == target (certain)."""
    out: set[int] = set()
    for cls in indiscernibility_classes(rows, attrs):
        if all(rows[i][decision] == target for i in cls):
            out.update(cls)
    return out


def upper_approximation(rows: Sequence[dict], attrs: Sequence[str], decision: str,
                        target: Hashable) -> set[int]:
    """Objects whose equivalence class contains at least one target (possible)."""
    out: set[int] = set()
    for cls in indiscernibility_classes(rows, attrs):
        if any(rows[i][decision] == target for i in cls):
            out.update(cls)
    return out


def boundary_region(rows: Sequence[dict], attrs: Sequence[str], decision: str,
                    target: Hashable) -> set[int]:
    """BN = upper - lower: the uncertain/ambiguous objects."""
    return upper_approximation(rows, attrs, decision, target) - \
        lower_approximation(rows, attrs, decision, target)


def positive_region(rows: Sequence[dict], attrs: Sequence[str], decision: str) -> set[int]:
    """Union of lower approximations over all decision values."""
    out: set[int] = set()
    for cls in indiscernibility_classes(rows, attrs):
        if len({rows[i][decision] for i in cls}) == 1:
            out.update(cls)
    return out


def gamma(rows: Sequence[dict], attrs: Sequence[str], decision: str) -> Fraction:
    """Dependency degree of D on attrs = |POS| / |U|, as an exact Fraction."""
    if not rows:
        return Fraction(0, 1)
    return Fraction(len(positive_region(rows, attrs, decision)), len(rows))


def attribute_quality(rows: Sequence[dict], attrs: Sequence[str], decision: str) -> dict:
    """Per-decision-value lower/upper/boundary sizes — the ambiguity breakdown."""
    out = {}
    for value in sorted(decision_values(rows, decision), key=str):
        lo = lower_approximation(rows, attrs, decision, value)
        up = upper_approximation(rows, attrs, decision, value)
        out[value] = {
            "lower": len(lo),
            "upper": len(up),
            "boundary": len(up - lo),
            "certainty": round(len(lo) / len(up), 4) if up else 1.0,
        }
    return out


def reducts(rows: Sequence[dict], attrs: Sequence[str], decision: str,
            max_attrs: int = 12) -> list[frozenset[str]]:
    """All minimal attribute subsets preserving gamma(C, D).

    Exhaustive over subsets — fine for the small attribute sets here. Guarded by
    `max_attrs` because 2^n blows up fast; raise it only deliberately.
    """
    attrs = list(attrs)
    if len(attrs) > max_attrs:
        raise ValueError(f"refusing exhaustive reduct search over {len(attrs)} attributes")

    full = gamma(rows, attrs, decision)
    found: list[frozenset[str]] = []
    for k in range(1, len(attrs) + 1):
        for combo in combinations(attrs, k):
            candidate = frozenset(combo)
            if any(r <= candidate for r in found):  # already covered by a smaller reduct
                continue
            if gamma(rows, combo, decision) == full:
                found.append(candidate)
    return sorted(found, key=lambda s: (len(s), sorted(s)))


def core(rows: Sequence[dict], attrs: Sequence[str], decision: str) -> set[str]:
    """Intersection of all reducts (attributes present in every reduct)."""
    rs = reducts(rows, attrs, decision)
    if not rs:
        return set()
    return set.intersection(*[set(r) for r in rs])


def significance(rows: Sequence[dict], attrs: Sequence[str], decision: str) -> dict[str, Fraction]:
    """Drop-one significance: gamma(C,D) - gamma(C - {a}, D) for each attribute."""
    base = gamma(rows, attrs, decision)
    out = {}
    for a in attrs:
        reduced = [x for x in attrs if x != a]
        out[a] = base - gamma(rows, reduced, decision)
    return out
