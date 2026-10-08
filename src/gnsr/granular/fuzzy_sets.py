"""Phase 2 / Task 2.3 — Rough/Fuzzy reasoning: approximations and boundary regions.

The scope asks for three things:
  * **lower approximation** — behaviours *confidently* associated with a TTP,
  * **upper approximation** — behaviours *possibly* associated with a TTP,
  * **boundary region** — the ambiguous/uncertain behaviours.

And the scope (authoritative) specifies **Rough + Fuzzy** Sets, not rough-only. The
bridge between them is the **rough membership function**:

    mu_X(x) = |[x]_B  intersect  X| / |[x]_B|

which is exactly a fuzzy membership degree induced by the rough partition — no
hand-authored membership functions required. That is the sense in which this project
uses fuzzy sets: the granularity comes from indiscernibility, and the fuzzy degree
comes from the composition of the granule.

We also implement **variable-precision rough sets (VPRS)**: the classic approximations
are the beta = 1.0 special case, and lowering beta lets a majority of a granule count as
evidence, which shrinks the boundary region in a controlled, measurable way.

VPRS constraint: **beta must be in (0.5, 1]**. With lower = {mu >= beta} and
upper = {mu > 1 - beta}, a beta <= 0.5 lets a record satisfy lower while failing upper,
so `lower subset of upper` — the defining property of a rough set — breaks. Measured at
beta = 0.5 this produced lower=1463 > upper=933. The bound is enforced, not assumed.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from fractions import Fraction

from .rough_sets import indiscernibility_classes

Target = str


def membership_table(rows: list[dict], attrs: list[str], decision: str) -> dict[Target, dict[int, Fraction]]:
    """Rough membership mu_X(x) for every target and every record, in one pass.

    Only strictly positive memberships are stored (a target absent from a granule has
    membership 0 by definition).
    """
    classes = indiscernibility_classes(rows, attrs)
    per_target: dict[Target, dict[int, Fraction]] = defaultdict(dict)
    for cls in classes:
        profile = Counter(rows[i][decision] for i in cls)
        n = len(cls)
        for i in cls:
            for target, count in profile.items():
                per_target[target][i] = Fraction(count, n)
    return {t: dict(m) for t, m in per_target.items()}


def lower_approximation(memberships: dict[int, Fraction], beta: Fraction = Fraction(1)) -> set[int]:
    """beta-lower approximation: records whose granule is at least beta-pure for the target.

    Requires beta > 1/2 so that lower is always a subset of upper (see module note).
    """
    if beta <= Fraction(1, 2):
        raise ValueError(f"beta must be > 1/2 for VPRS consistency, got {beta}")
    return {i for i, mu in memberships.items() if mu >= beta}


def upper_approximation(memberships: dict[int, Fraction], beta: Fraction = Fraction(1)) -> set[int]:
    """beta-upper approximation: records whose granule has more than (1 - beta) support."""
    if beta <= Fraction(1, 2):
        raise ValueError(f"beta must be > 1/2 for VPRS consistency, got {beta}")
    threshold = Fraction(1) - beta
    return {i for i, mu in memberships.items() if mu > threshold}


def boundary_region(memberships: dict[int, Fraction], beta: Fraction = Fraction(1)) -> set[int]:
    """BN = upper - lower: the records that are neither certainly nor certainly-not the target."""
    return upper_approximation(memberships, beta) - lower_approximation(memberships, beta)


def approximation_sizes(memberships: dict[int, Fraction], beta: Fraction = Fraction(1)) -> dict:
    lo = lower_approximation(memberships, beta)
    up = upper_approximation(memberships, beta)
    return {
        "lower": len(lo),
        "upper": len(up),
        "boundary": len(up - lo),
        "certainty": float(Fraction(len(lo), len(up))) if up else 1.0,
    }


def beta_sweep(rows: list[dict], attrs: list[str], decision: str,
               betas: tuple[Fraction, ...] = (Fraction(1), Fraction(9, 10), Fraction(3, 4),
                                              Fraction(2, 3), Fraction(3, 5))) -> list[dict]:
    """How the approximations change as we relax the purity requirement.

    beta = 1.0 is the classic rough set; beta < 1 is variable-precision (majority vote).
    All betas must be > 1/2: below that, the lower approximation would stop being a
    subset of the upper approximation and the rough-set structure collapses.
    """
    memberships = membership_table(rows, attrs, decision)
    total = len(rows)
    out = []
    for beta in betas:
        lower_total = 0
        upper_total = 0
        boundary_total = 0
        for m in memberships.values():
            s = approximation_sizes(m, beta)
            lower_total += s["lower"]
            upper_total += s["upper"]
            boundary_total += s["boundary"]
        out.append({
            "beta": str(beta),
            "beta_float": float(beta),
            "lower_total": lower_total,
            "upper_total": upper_total,
            "boundary_total": boundary_total,
            "pct_certain": lower_total / total if total else 0.0,
        })
    return out


def record_verdicts(rows: list[dict], memberships: dict[Target, dict[int, Fraction]]) -> list[dict]:
    """Per-record verdict: which TTPs are candidates and whether the evidence is certain.

    A record whose granule is decision-pure has exactly one candidate (membership 1.0)
    and is *certain*; anything else is *ambiguous* with a ranked candidate list.
    """
    n = len(rows)
    verdicts = []
    for i in range(n):
        cands = {t: m[i] for t, m in memberships.items() if i in m}
        ranked = sorted(cands.items(), key=lambda kv: (-kv[1], kv[0]))
        certain = len(cands) == 1 and next(iter(cands.values())) == 1
        verdicts.append({
            "index": i,
            "certain": certain,
            "n_candidates": len(cands),
            "top": ranked[0][0] if ranked else None,
            "top_mu": ranked[0][1] if ranked else Fraction(0),
            "candidates": [t for t, _ in ranked],
        })
    return verdicts


def verdict_summary(verdicts: list[dict]) -> dict:
    certain = [v for v in verdicts if v["certain"]]
    ambiguous = [v for v in verdicts if not v["certain"]]
    n_cands = Counter(v["n_candidates"] for v in verdicts)
    return {
        "records": len(verdicts),
        "certain": len(certain),
        "ambiguous": len(ambiguous),
        "pct_certain": len(certain) / len(verdicts) if verdicts else 0.0,
        "candidate_count_histogram": dict(sorted(n_cands.items())),
        "max_candidates": max((v["n_candidates"] for v in verdicts), default=0),
    }
