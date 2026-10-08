"""Task 2.0 CLI — Rough Set smoke test on a small labelled subset.

De-risks the thesis core: prove that on a real (small) slice of the behaviour
dataset we can build equivalence classes, compute lower/upper approximations and
the boundary region, and derive reducts + a core.

Usage:
    python scripts/12_roughset_smoke_test.py
"""

from __future__ import annotations

import csv
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR, REPORTS_DIR  # noqa: E402
from gnsr.granular.rough_sets import (  # noqa: E402
    attribute_quality,
    core,
    gamma,
    indiscernibility_classes,
    reducts,
    significance,
)

CSV_PATH = PROCESSED_DIR / "behavior_dataset.csv"
REPORT_PATH = REPORTS_DIR / "task_2_0_report.md"

# Low/medium-cardinality attributes: the realistic condition set.
CONDITION_ATTRS = [
    "executor", "platform", "elevation_required",
    "has_network", "has_pipe_or_redirect", "has_path", "command_length_bucket",
]
DECISION = "technique_id"
PER_TECHNIQUE = 10
TOP_TECHNIQUES = 6


def _load_subset() -> tuple[list[dict], list[str]]:
    with CSV_PATH.open(encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    counts: dict[str, int] = {}
    for r in rows:
        counts[r[DECISION]] = counts.get(r[DECISION], 0) + 1
    techniques = sorted(counts, key=lambda t: (-counts[t], t))[:TOP_TECHNIQUES]

    subset: list[dict] = []
    for t in techniques:
        picked = sorted((r for r in rows if r[DECISION] == t),
                        key=lambda r: (r["test_guid"] or "", r["test_name"] or ""))
        subset.extend(picked[:PER_TECHNIQUE])
    return subset, techniques


def main() -> int:
    if not CSV_PATH.exists():
        print(f"[rough] missing {CSV_PATH} -- run scripts/07_build_behavior_dataset.py")
        return 2

    rows, techniques = _load_subset()
    classes = indiscernibility_classes(rows, CONDITION_ATTRS)
    g_full = gamma(rows, CONDITION_ATTRS, DECISION)
    quality = attribute_quality(rows, CONDITION_ATTRS, DECISION)
    reds = reducts(rows, CONDITION_ATTRS, DECISION)
    core_attrs = core(rows, CONDITION_ATTRS, DECISION)
    sig = significance(rows, CONDITION_ATTRS, DECISION)

    # High-cardinality demonstration: adding primary_binary (565 distinct values
    # across the full corpus) makes classes near-singletons -> gamma jumps to 1.0.
    with_binary = CONDITION_ATTRS + ["primary_binary"]
    g_binary = gamma(rows, with_binary, DECISION)
    classes_binary = indiscernibility_classes(rows, with_binary)

    print(f"[rough] universe |U| = {len(rows)}  ({len(techniques)} techniques x <= {PER_TECHNIQUE})")
    print(f"[rough] equivalence classes under {len(CONDITION_ATTRS)} attrs: {len(classes)}")
    print(f"[rough] gamma(C,D) = {g_full}  ({float(g_full):.3f})")
    print(f"[rough] reducts: {[sorted(r) for r in reds]}")
    print(f"[rough] core: {sorted(core_attrs)}")
    print(f"[rough] +primary_binary -> classes {len(classes_binary)}, gamma {g_binary}")

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(
        _render(rows, techniques, classes, g_full, quality, reds, core_attrs, sig,
                g_binary, len(classes_binary)),
        encoding="utf-8",
    )
    print("[rough] wrote:", REPORT_PATH)
    return 0


def _render(rows, techniques, classes, g_full, quality, reds, core_attrs, sig,
            g_binary, n_classes_binary) -> str:
    q_rows = "\n".join(
        f"| {t} | {v['lower']} | {v['upper']} | {v['boundary']} | {v['certainty']} |"
        for t, v in quality.items()
    )
    reduct_rows = "\n".join(
        f"| {i + 1} | {len(r)} | {', '.join(sorted(r))} |" for i, r in enumerate(reds)
    )
    sig_rows = "\n".join(f"| {a} | {s} |" for a, s in sorted(sig.items(), key=lambda kv: -kv[1]))
    class_sizes = sorted((len(c) for c in classes), reverse=True)

    return f"""# Task 2.0 — Rough Set Smoke Test

Generated: {datetime.now(timezone.utc).isoformat()}
Source: `data/processed/behavior_dataset.csv` (subset: {len(techniques)} techniques x <= {PER_TECHNIQUE} records)

## Decision table

| Item | Value |
|---|---|
| Universe \\|U\\| | {len(rows)} |
| Condition attributes C | {', '.join(CONDITION_ATTRS)} |
| Decision attribute D | `{DECISION}` |
| Equivalence classes under IND(C) | {len(classes)} |
| Dependency gamma(C, D) | {g_full} = {float(g_full):.3f} |

Largest classes: {class_sizes[:10]}

## Ambiguity breakdown per technique

`certainty` = lower/upper. A value of 1.0 means every object in the class is
unambiguously that technique; lower values mean the evidence is genuinely ambiguous.

| technique | lower (certain) | upper (possible) | boundary | certainty |
|---|---|---|---|---|
{q_rows}

## Reducts (minimal attribute subsets preserving gamma)

| # | size | attributes |
|---|---|---|
{reduct_rows}

**Core** (attributes in every reduct): {sorted(core_attrs) if core_attrs else 'empty'}

## Attribute significance (drop-one)

| attribute | gamma loss if removed |
|---|---|
{sig_rows}

## High-cardinality pitfall (important for Task 2.1)

Adding `primary_binary` (565 distinct values across the full corpus) to the
condition set collapses the partition:

| attribute set | classes | gamma |
|---|---|---|
| C ({len(CONDITION_ATTRS)} attrs) | {len(classes)} | {float(g_full):.3f} |
| C + primary_binary | {n_classes_binary} | {float(g_binary):.3f} |

Near-singleton classes make gamma look perfect while the granule has no
discriminative value — it is memorisation, not generalisation. **Raw high-cardinality
attributes must be discretized/coarsened in Task 2.1, not used as-is.**

## Conclusion

The rough-set machinery runs end to end on real behaviour data: indiscernibility
classes, lower/upper approximations, boundary regions, reducts and core all compute.
The thesis core is viable; Task 2.1 can proceed on attribute design.
"""


if __name__ == "__main__":
    raise SystemExit(main())
