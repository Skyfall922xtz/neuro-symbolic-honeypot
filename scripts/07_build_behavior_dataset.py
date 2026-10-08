"""Task 1.4 CLI — build the labelled behaviour dataset from Atomic Red Team.

Usage:
    python scripts/07_build_behavior_dataset.py
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR, RAW_DIR, REPORTS_DIR  # noqa: E402
from gnsr.dataset.atomic_red_team import load_all  # noqa: E402
from gnsr.dataset.behavior_dataset import (  # noqa: E402
    assign_split,
    build_rows,
    dataset_stats,
    write_csv,
)

ART_ROOT = RAW_DIR / "atomic-red-team"
CSV_PATH = PROCESSED_DIR / "behavior_dataset.csv"
STATS_PATH = PROCESSED_DIR / "behavior_dataset_stats.json"
REPORT_PATH = REPORTS_DIR / "task_1_4_report.md"


def _attack_technique_ids() -> set[str]:
    path = PROCESSED_DIR / "attack_entities.json"
    if not path.exists():
        return set()
    ents = json.loads(path.read_text(encoding="utf-8"))
    return {t["attack_id"] for t in ents["techniques"]}


def main() -> int:
    if not ART_ROOT.exists():
        print(f"[dataset] missing {ART_ROOT} -- clone redcanaryco/atomic-red-team first")
        return 2

    records, meta = load_all(ART_ROOT)
    rows = assign_split(build_rows(records))
    write_csv(rows, CSV_PATH)

    stats = dataset_stats(rows, _attack_technique_ids())
    stats["ingest"] = meta
    STATS_PATH.write_text(json.dumps(stats, indent=2) + "\n", encoding="utf-8")

    print("[dataset] files: total", meta["files_total"],
          "| local", meta["files_local"],
          "| remote-fallback", meta["files_remote"],
          "| blocked", meta["files_blocked"])
    print("[dataset] rows:", stats["rows"])
    print("[dataset] distinct techniques:", stats["distinct_techniques"])
    print("[dataset] train/test:", stats["split_train"], "/", stats["split_test"])
    print("[dataset] platform histogram:", stats["platform_histogram"])
    print("[dataset] executor histogram:", stats["executor_histogram"])
    print("[dataset] KG coverage:", stats["kg_coverage"])
    print("[dataset] wrote:", CSV_PATH)

    REPORT_PATH.write_text(_render_report(stats), encoding="utf-8")
    print("[dataset] wrote:", REPORT_PATH)
    return 0


def _render_report(s: dict) -> str:
    plat = "\n".join(f"| {k} | {v} |" for k, v in sorted(s["platform_histogram"].items(), key=lambda x: -x[1]))
    exe = "\n".join(f"| {k} | {v} |" for k, v in sorted(s["executor_histogram"].items(), key=lambda x: -x[1]))
    bins = "\n".join(f"| {b} | {c} |" for b, c in s["primary_binary_top"])
    top = "\n".join(f"| {t} | {c} |" for t, c in s["techniques_with_most_tests"])
    cov = s["kg_coverage"]
    not_in = cov["not_in_kg"]
    not_in_txt = ", ".join(not_in) if not_in else "none"
    ing = s["ingest"]
    recovered_txt = ", ".join(ing["recovered"]) if ing["recovered"] else "none"
    blocked_txt = ", ".join(ing["blocked"]) if ing["blocked"] else "none"

    return f"""# Task 1.4 — Atomic Red Team Behaviour Dataset

Generated: {datetime.now(timezone.utc).isoformat()}
Source: `redcanaryco/atomic-red-team` @ `{ing['repo_sha']}` (shallow clone) · `atomics/T####/*.yaml`

## Ingestion

| Metric | Value |
|---|---|
| YAML files found | {ing['files_total']:,} |
| Read locally | {ing['files_local']:,} |
| Recovered via GitHub raw (AV-blocked locally) | {ing['files_remote']:,} |
| Permanently blocked | {ing['files_blocked']:,} |

Recovered: {recovered_txt}
Blocked: {blocked_txt}

Windows Defender blocks local reads of a few Atomic Red Team payload files
(they contain real attack code). Those are recovered from GitHub raw pinned to the
clone's commit SHA, so no technique is silently dropped.

## Summary

| Metric | Value |
|---|---|
| Behaviour records | {s['rows']:,} |
| Distinct techniques | {s['distinct_techniques']:,} |
| Sub-technique records | {s['sub_technique_rows']:,} |
| Train / test | {s['split_train']:,} / {s['split_test']:,} |
| Tests per technique (min / max) | {s['min_tests_per_technique']} / {s['max_tests_per_technique']} |
| elevation_required rows | {s['elevation_required']:,} |
| has_network rows | {s['has_network']:,} |

## Split

Stratified by technique (seed 42, 20% test). Every technique with >=2 tests appears
in both sides; single-test techniques go to train. Splitting by *test* (not by raw
row) avoids the same atomic leaking across train and test.

## Platform distribution

| platform | records |
|---|---|
{plat}

## Executor distribution

| executor | records |
|---|---|
{exe}

## Most common primary binaries

| binary | records |
|---|---|
{bins}

## Techniques with the most tests

| technique | records |
|---|---|
{top}

## Coverage against the ATT&CK knowledge graph (Task 1.1)

| Metric | Value |
|---|---|
| Techniques present in Atomic Red Team | {cov['art_techniques']:,} |
| Of those, present in the ATT&CK KG | {cov['in_attack_kg']:,} |
| Not in the KG | {len(not_in)} |

Not in KG: {not_in_txt}

## Columns

`technique_id, technique_name, sub_technique, test_guid, test_name, executor,
platform, elevation_required, primary_binary, has_network, has_pipe_or_redirect,
has_path, arg_count, command_length_bucket, split, command`

## Notes

- `file_access` and `prev_action` (from the plan's behaviour-record sketch) are NOT
  derivable from Atomic Red Team — they are honeypot *session* concepts and will be
  populated by the replay harness in Phase 4. This dataset covers command + executor
  context only.
- Attributes are deliberately simple; Task 2.1 will refine the discretization.
"""


if __name__ == "__main__":
    raise SystemExit(main())
