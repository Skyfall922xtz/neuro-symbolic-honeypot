"""Task 2.3 CLI — rough/fuzzy approximations and boundary regions.

Usage:
    python scripts/18_build_approximations.py
"""

from __future__ import annotations

import csv
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from fractions import Fraction
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR, REPORTS_DIR  # noqa: E402
from gnsr.granular.behavior_table import CONDITION_ATTRS  # noqa: E402
from gnsr.granular.fuzzy_sets import (  # noqa: E402
    approximation_sizes,
    beta_sweep,
    membership_table,
    record_verdicts,
    verdict_summary,
)

TABLE = PROCESSED_DIR / "behavior_table.csv"
OUT = PROCESSED_DIR / "approximations.json"
REPORT = REPORTS_DIR / "task_2_3_report.md"
DECISION = "technique_id"


def main() -> int:
    if not TABLE.exists():
        print(f"[approx] missing {TABLE} -- run scripts/14_build_behavior_table.py")
        return 2

    with TABLE.open(encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))

    memberships = membership_table(rows, CONDITION_ATTRS, DECISION)
    sweep = beta_sweep(rows, CONDITION_ATTRS, DECISION)
    verdicts = record_verdicts(rows, memberships)
    vsum = verdict_summary(verdicts)

    # per-TTP approximation at the classic beta = 1
    per_ttp = {}
    for target, m in memberships.items():
        per_ttp[target] = approximation_sizes(m, Fraction(1))

    print(f"[approx] records: {len(rows)}  targets: {len(memberships)}")
    for s in sweep:
        print(f"[approx] beta={s['beta']:>4}  lower={s['lower_total']:5} "
              f"upper={s['upper_total']:5} boundary={s['boundary_total']:5} "
              f"pct_certain={s['pct_certain']:.3f}")
    print(f"[approx] verdicts: certain={vsum['certain']} ambiguous={vsum['ambiguous']} "
          f"({vsum['pct_certain']:.1%} certain)")
    print(f"[approx] max candidates for a single record: {vsum['max_candidates']}")

    OUT.write_text(
        json.dumps(
            {
                "attrs": CONDITION_ATTRS,
                "decision": DECISION,
                "beta_sweep": sweep,
                "per_ttp_beta1": per_ttp,
                "verdict_summary": {
                    **vsum,
                    "candidate_count_histogram": {
                        str(k): v for k, v in vsum["candidate_count_histogram"].items()
                    },
                },
                "verdicts": [
                    {
                        "index": v["index"],
                        "certain": v["certain"],
                        "n_candidates": v["n_candidates"],
                        "top": v["top"],
                        "top_mu": float(v["top_mu"]),
                        "candidates": v["candidates"],
                    }
                    for v in verdicts
                ],
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(_render(rows, sweep, per_ttp, vsum, verdicts), encoding="utf-8")
    print(f"[approx] wrote: {OUT}")
    print(f"[approx] wrote: {REPORT}")
    return 0


def _render(rows, sweep, per_ttp, vsum, verdicts) -> str:
    sweep_rows = "\n".join(
        f"| {s['beta']} | {s['beta_float']:.3f} | {s['lower_total']:,} | {s['upper_total']:,} | "
        f"{s['boundary_total']:,} | {s['pct_certain']:.1%} |"
        for s in sweep
    )

    top_ttps = Counter(r["technique_id"] for r in rows).most_common(10)
    ttp_rows = "\n".join(
        f"| {t} | {n} | {per_ttp[t]['lower']:,} | {per_ttp[t]['upper']:,} | "
        f"{per_ttp[t]['boundary']:,} | {per_ttp[t]['certainty']:.2f} |"
        for t, n in top_ttps
    )

    hist = "\n".join(
        f"| {k} | {v:,} |" for k, v in sorted(vsum["candidate_count_histogram"].items())
    )

    worst = sorted((v for v in verdicts if not v["certain"]),
                   key=lambda v: (-v["n_candidates"], v["index"]))[:10]
    worst_rows = "\n".join(
        f"| {v['index']} | {v['n_candidates']} | {v['top']} | {float(v['top_mu']):.2f} | "
        f"{', '.join(v['candidates'][:5])}{' …' if v['n_candidates'] > 5 else ''} |"
        for v in worst
    )

    beta1 = sweep[0]
    relaxed = sweep[-1]

    return f"""# Task 2.3 — Rough / Fuzzy Approximations and Boundary Regions

Generated: {datetime.now(timezone.utc).isoformat()}
Source: `data/processed/behavior_table.csv` ({len(rows):,} records) · attrs = the 9 coarsened condition attributes

## The fuzzy bridge

Fuzzy sets enter through the **rough membership function**, which is a genuine fuzzy
membership degree induced by the rough partition — no hand-authored membership functions:

```
mu_X(x) = |[x]_B  intersect  X| / |[x]_B|
```

`mu = 1.0` means the whole granule is that TTP (certain). `mu = 0.5` means half the
granule is. This is what makes the method *Rough + Fuzzy* rather than rough-only.

## Lower / upper / boundary

Classic rough sets are the beta = 1.0 case of **variable-precision rough sets**:
lower = granules at least beta-pure, upper = granules with more than (1 - beta) support.

| beta | value | lower (certain) | upper (possible) | boundary (ambiguous) | % records certain |
|---|---|---|---|---|---|
{sweep_rows}

At beta = 1.0 (classic) **{beta1['lower_total']:,} records are certainly associated** with some
TTP and **{beta1['boundary_total']:,} sit in a boundary region**. Relaxing to beta = {relaxed['beta']}
raises certain evidence to {relaxed['lower_total']:,} records and shrinks the boundary to
{relaxed['boundary_total']:,} — the explicit precision/coverage trade-off the granular layer
makes visible and tunable.

## Per-TTP approximations (beta = 1.0, ten most frequent TTPs)

| technique | records | lower | upper | boundary | certainty (lower/upper) |
|---|---|---|---|---|---|
{ttp_rows}

## Per-record verdicts

Each record is either **certain** (its granule is decision-pure, exactly one candidate) or
**ambiguous** (a ranked candidate list).

| metric | value |
|---|---|
| Records | {vsum['records']:,} |
| Certain | {vsum['certain']:,} ({vsum['pct_certain']:.1%}) |
| Ambiguous | {vsum['ambiguous']:,} |
| Max candidates for one record | {vsum['max_candidates']} |

Candidate-count histogram:

| candidates | records |
|---|---|
{hist}

## Most ambiguous records

The hardest cases — a single-label classifier must guess here; the granular layer keeps
the full candidate set with membership degrees.

| record | # candidates | top | top mu | candidates |
|---|---|---|---|---|
{worst_rows}

## Notes

- Memberships are exact `Fraction`s, so beta comparisons are exact (no float epsilon).
- A record with one candidate always has membership 1.0 — a granule cannot be
  "mostly one target but only list that target".
- **VPRS constraint: beta must be in (0.5, 1].** With lower = `{{mu >= beta}}` and
  upper = `{{mu > 1 - beta}}`, a beta <= 0.5 lets a record satisfy lower while failing
  upper, so `lower subset of upper` — the defining property of a rough set — breaks.
  Measured at beta = 0.5 this gave lower = 1,463 > upper = 933. The bound is enforced
  in code, not assumed.
- Task 2.4 will use this to prune attributes; Phase 3 will feed these candidate sets and
  memberships to the SLM + knowledge graph as the uncertainty representation.
"""


if __name__ == "__main__":
    raise SystemExit(main())
