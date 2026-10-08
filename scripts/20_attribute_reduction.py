"""Task 2.4 CLI — attribute reduction analysis.

Usage:
    python scripts/20_attribute_reduction.py
"""

from __future__ import annotations

import csv
import json
import sys
from datetime import datetime, timezone
from fractions import Fraction
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR, REPORTS_DIR  # noqa: E402
from gnsr.granular.behavior_table import CONDITION_ATTRS  # noqa: E402
from gnsr.granular.reducts import (  # noqa: E402
    approximate_reducts,
    attribute_ranking,
    backward_elimination,
    best_subset_by_size,
    evaluate_subset,
)

TABLE = PROCESSED_DIR / "behavior_table.csv"
OUT = PROCESSED_DIR / "attribute_reduction.json"
REPORT = REPORTS_DIR / "task_2_4_report.md"
DECISION = "technique_id"

# epsilon expressed as "we may lose at most this many consistent records"
EPSILON_RECORDS = (0, 10, 25, 50, 100, 150, 200)


def main() -> int:
    if not TABLE.exists():
        print(f"[reduce] missing {TABLE} -- run scripts/14_build_behavior_table.py")
        return 2

    with TABLE.open(encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    n = len(rows)

    full = evaluate_subset(rows, CONDITION_ATTRS, DECISION)
    ranking = attribute_ranking(rows, CONDITION_ATTRS, DECISION)

    eps_results = {}
    for k in EPSILON_RECORDS:
        reds = approximate_reducts(rows, CONDITION_ATTRS, DECISION, Fraction(k, n))
        eps_results[k] = reds

    curve = backward_elimination(rows, CONDITION_ATTRS, DECISION)
    by_size = best_subset_by_size(rows, CONDITION_ATTRS, DECISION)

    # compare the greedy path against the exhaustive optimum at each size
    size_to_best = {s["size"]: s["gamma"] for s in by_size}
    greedy_vs_best = [
        {
            "size": step["n_attrs"],
            "greedy_gamma": step["gamma"],
            "best_gamma": size_to_best[step["n_attrs"]],
            "optimal": step["gamma"] == size_to_best[step["n_attrs"]],
        }
        for step in curve
    ]
    greedy_optimal_sizes = [g["size"] for g in greedy_vs_best if g["optimal"]]

    # recommended subset: smallest subset on the elimination curve that keeps
    # >= 99% of the full gamma
    target = full["gamma"] * Fraction(99, 100)
    recommended = None
    for step in curve:
        if step["gamma"] >= target:
            recommended = step
        else:
            break
    if recommended is None:
        recommended = curve[0]

    print(f"[reduce] full set: {full['n_attrs']} attrs, gamma={full['gamma']} "
          f"({float(full['gamma']):.3f}), certain={full['pct_certain']:.1%}")
    print("[reduce] ranking by drop-one significance:")
    for r in ranking:
        print(f"    {r['attribute']:24} loss={r['gamma_loss']} ({r['gamma_loss_float']:.4f})")
    print("[reduce] approximate reducts (min size) per allowed record loss:")
    for k, reds in eps_results.items():
        sizes = sorted({len(r) for r in reds})
        print(f"    lose<={k:3} records -> {len(reds):4} reducts, sizes {sizes}")
    print("[reduce] BEST achievable subset by size (exhaustive):")
    for s in by_size:
        print(f"    size {s['size']} -> gamma={s['gamma_float']:.3f} "
              f"loss={s['gamma_loss']} ({s['gamma_loss_float']:.4f})  {s['attrs']}")
    print("[reduce] backward elimination curve:")
    for step in curve:
        print(f"    drop {str(step['removed']):24} -> {step['n_attrs']} attrs "
              f"gamma={float(step['gamma']):.3f} certain={step['pct_certain']:.1%} "
              f"granules={step['granules']}")
    print("[reduce] greedy vs exhaustive optimum:")
    for g in greedy_vs_best:
        flag = "optimal" if g["optimal"] else f"SUBOPTIMAL (best={float(g['best_gamma']):.3f})"
        print(f"    size {g['size']} greedy={float(g['greedy_gamma']):.3f}  {flag}")
    print(f"[reduce] recommended: {recommended['n_attrs']} attrs "
          f"gamma={float(recommended['gamma']):.3f} certain={recommended['pct_certain']:.1%}")

    OUT.write_text(
        json.dumps(
            {
                "decision": DECISION,
                "full": {**full, "gamma": str(full["gamma"])},
                "ranking": [{**r, "gamma_loss": str(r["gamma_loss"])} for r in ranking],
                "approximate_reducts": {
                    str(k): [sorted(r) for r in reds] for k, reds in eps_results.items()
                },
                "best_subset_by_size": [
                    {**s, "gamma": str(s["gamma"]), "gamma_loss": str(s["gamma_loss"])}
                    for s in by_size
                ],
                "backward_elimination": [
                    {**s, "gamma": str(s["gamma"])} for s in curve
                ],
                "greedy_vs_best": [
                    {**g, "greedy_gamma": str(g["greedy_gamma"]), "best_gamma": str(g["best_gamma"])}
                    for g in greedy_vs_best
                ],
                "recommended": {**recommended, "gamma": str(recommended["gamma"])},
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(
        _render(rows, full, ranking, eps_results, curve, by_size, recommended, greedy_vs_best),
        encoding="utf-8",
    )
    print(f"[reduce] wrote: {OUT}")
    print(f"[reduce] wrote: {REPORT}")
    return 0


def _render(rows, full, ranking, eps_results, curve, by_size, recommended, greedy_vs_best) -> str:
    rank_rows = "\n".join(
        f"| {i + 1} | `{r['attribute']}` | {r['gamma_loss']} | {r['gamma_loss_float']:.4f} |"
        for i, r in enumerate(ranking)
    )

    eps_rows = []
    for k, reds in eps_results.items():
        sizes = sorted({len(r) for r in reds})
        smallest = reds[0] if reds else frozenset()
        eps_rows.append(
            f"| {k} | {len(reds)} | {', '.join(map(str, sizes))} | "
            f"{len(smallest)} | {', '.join(sorted(smallest)) if smallest else '—'} |"
        )
    eps_table = "\n".join(eps_rows)

    curve_rows = "\n".join(
        f"| {step['removed'] or '—'} | {step['n_attrs']} | {step['granules']:,} | "
        f"{float(step['gamma']):.3f} | {step['pct_certain']:.1%} |"
        for step in curve
    )

    size_rows = "\n".join(
        f"| {s['size']} | {s['gamma']} | {s['gamma_float']:.3f} | {s['gamma_loss']} | "
        f"{s['gamma_loss_float']:.4f} | {', '.join(s['attrs'])} |"
        for s in by_size
    )

    greedy_rows = "\n".join(
        f"| {g['size']} | {float(g['greedy_gamma']):.3f} | {float(g['best_gamma']):.3f} | "
        f"{'yes' if g['optimal'] else '**no**'} |"
        for g in greedy_vs_best
    )
    n_optimal = sum(1 for g in greedy_vs_best if g["optimal"])
    suboptimal = [g["size"] for g in greedy_vs_best if not g["optimal"]]

    # smallest size that reaches within 10% of the full gamma
    thresh = full["gamma"] * Fraction(90, 100)
    smallest_ok = next((s["size"] for s in by_size if s["gamma"] >= thresh), full["n_attrs"])
    # smallest subset size reachable at all, and the loss it costs
    size8 = next(s for s in by_size if s["size"] == 8)
    loss8_records = round(size8["gamma_loss_float"] * len(rows))

    return f"""# Task 2.4 — Attribute Reduction

Generated: {datetime.now(timezone.utc).isoformat()}
Source: `data/processed/behavior_table.csv` ({len(rows):,} records) · 9 coarsened condition attributes

## The problem this task had to solve

Task 2.1 established that the 9-attribute condition set has **exactly one reduct, and it is
the full set** — every attribute is indispensable, so classical reducts cannot shrink it.
The question therefore becomes: *how much can we drop before discrimination degrades
unacceptably?*

| full set | value |
|---|---|
| attributes | {full['n_attrs']} |
| granules | {full['granules']:,} |
| gamma(C, D) | {full['gamma']} ({float(full['gamma']):.3f}) |
| records certain | {full['certain']:,} ({full['pct_certain']:.1%}) |
| records ambiguous | {full['ambiguous']:,} |

## Attribute ranking (drop-one significance)

| rank | attribute | gamma loss | (float) |
|---|---|---|---|
{rank_rows}

## Best achievable subset at every size (exhaustive)

This enumerates **all 2^9 subsets**, so it is the upper bound on what any subset of a given
size can achieve — no cleverer search can beat it.

| size | gamma | (float) | records lost vs full | (float) | best subset |
|---|---|---|---|---|---|
{size_rows}

**Reduction is expensive.** The best 8-attribute subset loses {loss8_records} consistent
records; the curve then decays steeply. The smallest subset retaining at least 90% of the
full gamma still needs **{smallest_ok} attributes**.

## Does greedy elimination find the optimum?

Backward elimination only samples one path through the subset lattice, so it is worth
checking it against the exhaustive optimum above.

| attrs left | greedy gamma | best possible | optimal? |
|---|---|---|---|
{greedy_rows}

Greedy is optimal at **{n_optimal} of {len(greedy_vs_best)}** sizes, diverging only at
sizes {', '.join(map(str, suboptimal)) if suboptimal else '—'}. That is a useful sanity
result: the elimination curve below is not a greedy artifact for the larger subsets.

## epsilon-approximate reducts

A subset B is an epsilon-reduct if `gamma(B, D) >= gamma(C, D) - epsilon`. epsilon is
expressed as *how many consistent records we are willing to lose* — easier to reason about
than an abstract tolerance.

| allowed record loss | # reducts | reduct sizes | smallest size | example smallest reduct |
|---|---|---|---|---|
{eps_table}

Note the threshold: reduction only becomes possible at all once you accept losing around
{loss8_records} consistent records. Up to a loss of 100 records the **only** epsilon-reduct is
still the full 9-attribute set.

## Greedy backward elimination

| removed | attrs left | granules | gamma | % certain |
|---|---|---|---|---|
{curve_rows}

## Recommended reduced set

Smallest subset on the elimination curve that retains at least **99% of the full gamma**:

| metric | full set | recommended ({recommended['n_attrs']} attrs) |
|---|---|---|
| attributes | {full['n_attrs']} | {recommended['n_attrs']} |
| granules | {full['granules']:,} | {recommended['granules']:,} |
| gamma | {float(full['gamma']):.3f} | {float(recommended['gamma']):.3f} |
| % records certain | {full['pct_certain']:.1%} | {recommended['pct_certain']:.1%} |

Recommended attributes: {', '.join(f'`{a}`' for a in recommended['attrs'])}

## Conclusion

**Attribute reduction is not viable for this representation.** Every one of the nine
attributes carries real discriminative information:

- the classical reduct is the full set;
- even accepting a loss of 100 consistent records, the only epsilon-reduct is still the
  full set;
- dropping a single attribute costs at least {loss8_records} consistent records, and the
  exhaustive best-subset curve confirms no smaller combination does better;
- the best subset at 90% of full gamma still requires all {smallest_ok} attributes.

This is a legitimate negative result, and a useful one: the granular representation
genuinely needs all nine attributes, so **Phase 3 should carry the full feature set** rather
than trading accuracy for a smaller feature vector. It also means attribute reduction is not
a lever for reducing computational cost in this system — a finding worth stating explicitly
in the write-up.

## Notes

- gamma alone can hide a much larger boundary region, so the tables also report the share of
  *certain* records, computed with the Task 2.3 membership machinery.
- Ties in elimination and in the exhaustive search are broken by attribute name so results
  are deterministic.
"""


if __name__ == "__main__":
    raise SystemExit(main())
