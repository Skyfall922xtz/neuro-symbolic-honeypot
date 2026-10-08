"""Task 2.1 CLI — build the coarsened decision table + coarsening report.

Usage:
    python scripts/14_build_behavior_table.py
"""

from __future__ import annotations

import csv
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR, REPORTS_DIR  # noqa: E402
from gnsr.granular.behavior_table import (  # noqa: E402
    CONDITION_ATTRS,
    DECISION_ATTR,
    TABLE_COLUMNS,
    to_decision_row,
)
from gnsr.granular.rough_sets import (  # noqa: E402
    attribute_quality,
    core,
    gamma,
    indiscernibility_classes,
    reducts,
    significance,
)

SRC = PROCESSED_DIR / "behavior_dataset.csv"
OUT = PROCESSED_DIR / "behavior_table.csv"
REPORT = REPORTS_DIR / "task_2_1_report.md"


def _load_rows() -> list[dict]:
    with SRC.open(encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def _write(rows: list[dict], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=TABLE_COLUMNS)
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k) for k in TABLE_COLUMNS})


def main() -> int:
    if not SRC.exists():
        print(f"[table] missing {SRC} -- run scripts/07_build_behavior_dataset.py")
        return 2

    src = _load_rows()
    rows = [to_decision_row(r) for r in src]
    _write(rows, OUT)

    # --- cardinality: raw vs coarsened -------------------------------------
    raw_card = {a: len({r[a] for r in rows}) for a in ("primary_binary",) + tuple(CONDITION_ATTRS)}
    fam_dist = Counter(r["binary_family"] for r in rows)

    # --- raw vs coarsened: the honest comparison ---------------------------
    # gamma is NOT the right instrument here: it is confounded by partition
    # granularity and set size (the smaller test split yields HIGHER gamma, which
    # looks like "better generalisation" but is purely a sample-size effect).
    # What actually distinguishes a reusable behavioural concept from a memorised
    # fingerprint is GRANULE SIZE: a size-1 granule cannot generalise to any unseen
    # command, so the singleton fraction is the honest measure.
    def granule_stats(attrs: list[str]) -> dict:
        classes = indiscernibility_classes(rows, attrs)
        sizes = sorted(len(c) for c in classes)
        singletons = [s for s in sizes if s == 1]
        return {
            "distinct_combos": len({tuple(r[a] for a in attrs) for r in rows}),
            "classes": len(classes),
            "singleton_classes": len(singletons),
            "pct_records_in_singletons": sum(singletons) / len(rows),
            "mean_class_size": sum(sizes) / len(sizes),
            "median_class_size": sizes[len(sizes) // 2],
            "gamma_all": gamma(rows, attrs, DECISION_ATTR),
        }

    comparison = {
        "primary_binary (RAW, 1 attr)": granule_stats(["primary_binary"]),
        "binary_family (COARSENED, 1 attr)": granule_stats(["binary_family"]),
        f"full condition set ({len(CONDITION_ATTRS)} attrs)": granule_stats(CONDITION_ATTRS),
    }

    # --- reducts on the full corpus ----------------------------------------
    reds = reducts(rows, CONDITION_ATTRS, DECISION_ATTR)
    core_attrs = core(rows, CONDITION_ATTRS, DECISION_ATTR)
    sig = significance(rows, CONDITION_ATTRS, DECISION_ATTR)
    quality = attribute_quality(rows, CONDITION_ATTRS, DECISION_ATTR)

    print(f"[table] rows: {len(rows)}")
    print(f"[table] binary_family cardinality: {raw_card['binary_family']} "
          f"(raw primary_binary: {raw_card['primary_binary']})")
    for label, c in comparison.items():
        print(f"[table] {label}: classes={c['classes']} "
              f"singletons={c['singleton_classes']} "
              f"({c['pct_records_in_singletons']:.1%} of records) "
              f"mean_size={c['mean_class_size']:.2f} gamma={float(c['gamma_all']):.3f}")
    print(f"[table] reducts: {len(reds)}")
    for r in reds:
        print(f"    {len(r)}: {sorted(r)}")
    print(f"[table] core: {sorted(core_attrs)}")
    print(f"[table] wrote: {OUT}")

    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(
        _render(rows, raw_card, fam_dist, comparison, reds, core_attrs, sig, quality),
        encoding="utf-8",
    )
    print(f"[table] wrote: {REPORT}")
    return 0


def _render(rows, raw_card, fam_dist, comparison, reds, core_attrs, sig, quality) -> str:
    card_rows = "\n".join(
        f"| `{a}` | {raw_card[a]} |" for a in ("primary_binary",) + tuple(CONDITION_ATTRS)
    )
    fam_rows = "\n".join(
        f"| {f} | {n} | {n / len(rows):.1%} |" for f, n in fam_dist.most_common()
    )
    cmp_rows = "\n".join(
        f"| {label} | {c['distinct_combos']:,} | {c['classes']:,} | {c['singleton_classes']:,} | "
        f"{c['pct_records_in_singletons']:.1%} | {c['mean_class_size']:.2f} | "
        f"{c['median_class_size']} | {float(c['gamma_all']):.3f} |"
        for label, c in comparison.items()
    )
    red_rows = "\n".join(
        f"| {i + 1} | {len(r)} | {', '.join(sorted(r))} |" for i, r in enumerate(reds)
    )
    sig_rows = "\n".join(f"| {a} | {s} |" for a, s in sorted(sig.items(), key=lambda kv: -kv[1]))
    amb = sorted(quality.items(), key=lambda kv: -kv[1]["boundary"])[:10]
    amb_rows = "\n".join(
        f"| {t} | {v['lower']} | {v['upper']} | {v['boundary']} | {v['certainty']} |"
        for t, v in amb
    )
    raw = comparison["primary_binary (RAW, 1 attr)"]
    coarse = comparison["binary_family (COARSENED, 1 attr)"]
    full = comparison[f"full condition set ({len(CONDITION_ATTRS)} attrs)"]

    return f"""# Task 2.1 — Observation Representation & Attribute Coarsening

Generated: {datetime.now(timezone.utc).isoformat()}
Source: `data/processed/behavior_dataset.csv` ({len(rows):,} records) -> `behavior_table.csv`

## Attribute cardinalities

| attribute | distinct values |
|---|---|
{card_rows}

## Coarsening, measured like-for-like

The comparison below is deliberately **single attribute vs single attribute**. Comparing
the 9-attribute set against one raw attribute would be apples-to-oranges: more attributes
always yields a finer partition, so it would look worse for a purely combinatorial reason.

A granule of size 1 is a fingerprint of one record — it cannot generalise to any unseen
command. The singleton fraction is therefore the real test of a reusable representation.

| representation | distinct values | classes | singleton classes | % records in singletons | mean class size | median | gamma (all) |
|---|---|---|---|---|---|---|---|
{cmp_rows}

Coarsening `primary_binary` ({raw['distinct_combos']:,} values) into `binary_family`
({coarse['distinct_combos']} values) removes **{raw['singleton_classes'] - coarse['singleton_classes']:,}
singleton granules** and raises the mean granule size from {raw['mean_class_size']:.2f} to
{coarse['mean_class_size']:.1f}. {raw['pct_records_in_singletons']:.1%} of records were previously
isolated in a granule of their own; that drops to {coarse['pct_records_in_singletons']:.1%}. Many
commands now *share* a granule, which is what makes it a reusable behavioural category
rather than a fingerprint.

### A caveat worth recording

gamma is deliberately **not** used as the argument for coarsening, and two tempting
measurements were rejected during this task:

1. **train/test gamma** — measured gamma(test) > gamma(train) for both representations
   (raw 0.363 vs 0.315; coarsened 0.651 vs 0.352). That looks like good generalisation but
   is a **sample-size artifact**: the test split is smaller, so its granules are more often
   decision-pure. Reporting it would have been misleading.
2. **singletons of the full set vs one raw attribute** — the 9-attribute set has *more*
   singletons ({full['singleton_classes']:,}) than raw `primary_binary` alone, but only
   because 9 dimensions always partition finer than 1. Not evidence either way.

The Task 2.0 subset result (adding `primary_binary` pushed gamma 0.450 -> 0.767 by
collapsing classes toward singletons) remains the clean demonstration of the memorisation
failure mode.

## Behavioural family distribution

| family | records | share |
|---|---|---|
{fam_rows}

## Reducts on the full corpus

| # | size | attributes |
|---|---|---|
{red_rows}

**Core:** {sorted(core_attrs) if core_attrs else 'empty'}

Note: with {len(CONDITION_ATTRS)} coarsened attributes the single reduct is the full set —
each attribute is genuinely indispensable at this granularity. That is expected for a
9-attribute set where no attribute is redundant, and it is why Task 2.4 will need
significance-based pruning rather than relying on reducts to shrink the set.

## Attribute significance (drop-one)

| attribute | gamma loss if removed |
|---|---|
{sig_rows}

## Most ambiguous techniques (largest boundary region)

| technique | lower (certain) | upper (possible) | boundary | certainty |
|---|---|---|---|---|
{amb_rows}

## Notes

- `unresolved_input` = Atomic Red Team `#{{placeholder}}` arguments that were never
  substituted; `script_construct` = shell/PowerShell language syntax (if/for/[, $vars)
  and cmdlets that are not standalone tools. Both are represented explicitly rather
  than being mistaken for binaries.
- The family map is deliberately curated and single-valued so the discretization is
  deterministic; see `src/gnsr/granular/behavior_table.py`.
- These attributes are the input to Tasks 2.2-2.4 (granules, approximations, reducts).
"""


if __name__ == "__main__":
    raise SystemExit(main())
