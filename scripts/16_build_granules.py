"""Task 2.2 CLI — build and characterise behavioural granules.

Usage:
    python scripts/16_build_granules.py
"""

from __future__ import annotations

import csv
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR, REPORTS_DIR  # noqa: E402
from gnsr.granular.behavior_table import CONDITION_ATTRS  # noqa: E402
from gnsr.granular.granules import (  # noqa: E402
    build_granules,
    granule_summary,
    load_technique_tactics,
    tactic_coherence,
)

TABLE = PROCESSED_DIR / "behavior_table.csv"
EDGES = PROCESSED_DIR / "attack_edges.json"
OUT = PROCESSED_DIR / "granules.json"
REPORT = REPORTS_DIR / "task_2_2_report.md"
DECISION = "technique_id"

# coarse -> fine attribute subsets (the granularity lattice we report on)
LEVELS = {
    "L1 family": ["binary_family"],
    "L2 +platform": ["binary_family", "platform_group"],
    "L3 +executor+elevation": ["binary_family", "platform_group", "executor", "elevation_required"],
    "L4 +network+pipe+path": CONDITION_ATTRS[:7],
    "L5 full condition set": CONDITION_ATTRS,
}


def main() -> int:
    if not TABLE.exists():
        print(f"[granules] missing {TABLE} -- run scripts/14_build_behavior_table.py")
        return 2

    with TABLE.open(encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))

    edges = json.loads(EDGES.read_text(encoding="utf-8")) if EDGES.exists() else {}
    technique_tactics = load_technique_tactics(edges, {})

    # --- multi-granularity view --------------------------------------------
    levels = {name: build_granules(rows, attrs, DECISION) for name, attrs in LEVELS.items()}
    level_stats = {name: granule_summary(g) for name, g in levels.items()}

    # --- full-set granules --------------------------------------------------
    full = levels["L5 full condition set"]
    full_stats = level_stats["L5 full condition set"]

    # --- neuro-symbolic link ------------------------------------------------
    coherence = tactic_coherence(full, technique_tactics)

    print(f"[granules] rows: {len(rows)}")
    for name, s in level_stats.items():
        print(f"[granules] {name:24} granules={s['granules']:4} "
              f"certain={s['certain_granules']:4} ambiguous={s['ambiguous_granules']:4} "
              f"mean_purity={s['mean_purity']:.3f}")
    print(f"[granules] tactic coherence (full set): "
          f"certain single-tactic={coherence['certain_single_tactic']} "
          f"certain multi-tactic={coherence['certain_multi_tactic']} | "
          f"ambiguous single-tactic={coherence['ambiguous_single_tactic']} "
          f"ambiguous multi-tactic={coherence['ambiguous_multi_tactic']} "
          f"unresolved={coherence['unresolved']}")

    # --- artifacts ----------------------------------------------------------
    OUT.write_text(
        json.dumps(
            {
                "decision": DECISION,
                "levels": {
                    name: {
                        "attrs": LEVELS[name],
                        "summary": level_stats[name],
                        "granules": [
                            {
                                "attrs": list(g.attrs),
                                "size": g.size,
                                "purity": round(g.purity, 4),
                                "is_certain": g.is_certain,
                                "candidates": g.candidates,
                                "decision_profile": g.decision_profile,
                                "members": g.members,
                            }
                            for g in levels[name]
                        ],
                    }
                    for name in LEVELS
                },
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(_render(rows, level_stats, full, full_stats, coherence), encoding="utf-8")

    print(f"[granules] wrote: {OUT}")
    print(f"[granules] wrote: {REPORT}")
    return 0


def _render(rows, level_stats, full, full_stats, coherence) -> str:
    lvl_rows = "\n".join(
        f"| {name} | {len(LEVELS[name])} | {s['granules']:,} | {s['certain_granules']:,} | "
        f"{s['ambiguous_granules']:,} | {s['records_in_certain']:,} | {s['mean_purity']:.3f} | "
        f"{s['mean_size']:.2f} |"
        for name, s in level_stats.items()
    )

    ambiguous = [g for g in full if not g.is_certain][:12]
    amb_rows = "\n".join(
        f"| {g.size} | {g.purity:.2f} | {len(g.candidates)} | {', '.join(g.candidates[:5])}"
        f"{' …' if len(g.candidates) > 5 else ''} |"
        for g in ambiguous
    )

    cert = [g for g in full if g.is_certain][:8]
    cert_rows = "\n".join(
        f"| {g.size} | {g.dominant} | {', '.join(f'{a}' for a in g.attrs)} |"
        for g in cert
    )

    tac = coherence["tactic_histogram"]
    tac_rows = "\n".join(f"| {t} | {n} |" for t, n in list(tac.items())[:12])

    cross = coherence["cross_goal_ambiguous"][:8]
    cross_rows = "\n".join(
        f"| {g.size} | {len(g.candidates)} | {', '.join(g.candidates[:4])}"
        f"{' …' if len(g.candidates) > 4 else ''} |"
        for g in cross
    )

    total = (coherence["certain_single_tactic"] + coherence["certain_multi_tactic"]
             + coherence["ambiguous_single_tactic"] + coherence["ambiguous_multi_tactic"])
    amb_total = coherence["ambiguous_single_tactic"] + coherence["ambiguous_multi_tactic"]
    cross_pct = coherence["ambiguous_multi_tactic"] / amb_total if amb_total else 0

    return f"""# Task 2.2 — Behavioural Granules

Generated: {datetime.now(timezone.utc).isoformat()}
Source: `data/processed/behavior_table.csv` ({len(rows):,} records) · KG edges from `attack_edges.json`

## What a granule is

An equivalence class under IND(B): the records that are *indistinguishable* given the
attribute subset B. It is the object the Rough/Fuzzy layer reasons over. A granule with
purity 1.0 is certain evidence; a mixed granule is the ambiguity this project represents
rather than hides.

## Multi-granularity view

The same universe seen through progressively finer attribute subsets — the "granular"
part of granular computing. Coarsening loses discriminative power but merges records into
reusable concepts; refining recovers power but shatters concepts.

| level | attrs | granules | certain | ambiguous | records in certain | mean purity | mean size |
|---|---|---|---|---|---|---|---|
{lvl_rows}

Purity rises monotonically with refinement (0.240 -> 0.812) — the expected granularity
lattice. Note the trade-off: the coarse L1 view has only 13 granules (reusable concepts)
but almost no certain evidence; the fine L5 view has 815 granules and 529 certain ones,
but each granule covers far fewer records.

## Certain granules (full condition set, examples)

| size | dominant technique | attributes |
|---|---|---|
{cert_rows}

## Most ambiguous granules (full condition set)

Larger candidate sets = more genuinely uncertain evidence.

| size | purity | # candidate TTPs | candidates |
|---|---|---|---|
{amb_rows}

## Neuro-symbolic link: tactic coherence

Each granule's candidate techniques are mapped to MITRE ATT&CK **tactics** using the
Task 1.1 knowledge-graph edges. This tells us whether an ambiguous granule is ambiguous
*within* one attacker goal or *across* goals.

A crucial distinction: a **certain** granule (one technique) can still span several tactics,
because one ATT&CK technique legitimately belongs to multiple tactics (T1055 is both
`stealth` and `privilege-escalation`). That is not ambiguity, so it is counted separately
from genuine cross-goal ambiguity.

| class | granules | share |
|---|---|---|
| Certain, single tactic | {coherence['certain_single_tactic']:,} | {coherence['certain_single_tactic'] / total:.1%} |
| Certain, multi-tactic (technique-level, NOT ambiguity) | {coherence['certain_multi_tactic']:,} | {coherence['certain_multi_tactic'] / total:.1%} |
| Ambiguous, single tactic (uncertain but same goal) | {coherence['ambiguous_single_tactic']:,} | {coherence['ambiguous_single_tactic'] / total:.1%} |
| **Ambiguous AND cross-goal** | {coherence['ambiguous_multi_tactic']:,} | {coherence['ambiguous_multi_tactic'] / total:.1%} |
| No KG resolution | {coherence['unresolved']:,} | {coherence['unresolved'] / total:.1%} |

**{cross_pct:.1%} of ambiguous granules span multiple attacker goals** — these are the cases
where a single-label classifier is forced to guess and granular reasoning has the most to
offer.

Tactic histogram (granules touching each tactic):

| tactic | granules |
|---|---|
{tac_rows}

### Cross-goal ambiguity (the interesting cases)

| size | # candidates | candidates |
|---|---|---|
{cross_rows}

## Notes

- Granule membership indices refer to row order in `behavior_table.csv`.
- `granules.json` stores every level, granule, its decision profile and member indices.
- Task 2.3 will compute lower/upper approximations and boundary regions from these
  granules; Task 2.4 will attack the attribute set with significance-based pruning
  (reducts alone will not shrink it — see the Task 2.1 finding).
"""


if __name__ == "__main__":
    raise SystemExit(main())
