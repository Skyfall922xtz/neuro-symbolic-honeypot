"""Task 1.4 / gate — verify the behaviour dataset.

Usage:
    python scripts/08_verify_task_1_4.py
"""

from __future__ import annotations

import csv
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR  # noqa: E402

CSV_PATH = PROCESSED_DIR / "behavior_dataset.csv"
STATS_PATH = PROCESSED_DIR / "behavior_dataset_stats.json"

EXPECTED_ROWS = 1878
EXPECTED_TECHNIQUES = 344


def main() -> int:
    if not CSV_PATH.exists():
        print(f"[verify] missing {CSV_PATH} -- run scripts/07_build_behavior_dataset.py")
        return 1

    with CSV_PATH.open(encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    stats = json.loads(STATS_PATH.read_text(encoding="utf-8"))
    attack_ids = {t["attack_id"] for t in
                  json.loads((PROCESSED_DIR / "attack_entities.json").read_text(encoding="utf-8"))["techniques"]}

    checks: list[tuple[bool, str, str]] = []

    def add(ok: bool, name: str, detail: str = "") -> None:
        checks.append((bool(ok), name, detail))

    # --- shape ---
    add(len(rows) == EXPECTED_ROWS, f"row count == {EXPECTED_ROWS}", f"got {len(rows)}")
    techniques = {r["technique_id"] for r in rows}
    add(len(techniques) == EXPECTED_TECHNIQUES,
        f"distinct techniques == {EXPECTED_TECHNIQUES}", f"got {len(techniques)}")

    # --- label coverage: every technique must exist in the ATT&CK KG ---
    missing = sorted(techniques - attack_ids)
    add(not missing, "every technique exists in the ATT&CK KG", f"missing: {missing[:5]}")

    # --- split integrity ---
    splits = Counter(r["split"] for r in rows)
    add(set(splits) == {"train", "test"}, "split values are exactly {train,test}", str(dict(splits)))
    add(splits["train"] + splits["test"] == len(rows), "train+test == rows",
        f"{splits['train']}+{splits['test']}")

    # no duplicate test_guid (each atomic test is one row)
    guids = [r["test_guid"] for r in rows if r["test_guid"]]
    dupes = [g for g, c in Counter(guids).items() if c > 1]
    add(not dupes, "no duplicate test_guid", f"dupes: {dupes[:5]}")

    # every technique with >=2 tests should appear on both sides
    per_tech = defaultdict(set)
    for r in rows:
        per_tech[r["technique_id"]].add(r["split"])
    multi = {t: s for t, s in per_tech.items() if len([r for r in rows if r["technique_id"] == t]) >= 2}
    not_both = [t for t, s in multi.items() if s != {"train", "test"}]
    add(not not_both, "multi-test techniques appear in BOTH splits", f"violations: {not_both[:5]}")

    # --- discretization sanity ---
    add(all(r["platform"] for r in rows), "platform attribute populated")
    add(all(r["executor"] for r in rows), "executor attribute populated")
    add(all(r["command_length_bucket"] in {"short", "medium", "long"} for r in rows),
        "command_length_bucket in {short,medium,long}")
    add(all(r["arg_count"].isdigit() for r in rows), "arg_count numeric")

    # --- golden ---
    t1059_1 = [r for r in rows if r["technique_id"] == "T1059.001"]
    add(bool(t1059_1), "golden: T1059.001 (PowerShell) present", f"{len(t1059_1)} rows")
    add(any(r["executor"] == "powershell" for r in t1059_1),
        "golden: T1059.001 has powershell executor")
    add(stats["kg_coverage"]["not_in_kg"] == [], "stats: no technique missing from KG")

    passed = sum(1 for ok, _, _ in checks if ok)
    width = max(len(n) for _, n, _ in checks)
    for ok, name, detail in checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name:<{width}}  {detail}")
    print(f"\n[verify] {passed}/{len(checks)} checks passed")
    if passed != len(checks):
        print("[verify] GATE FAILED")
        return 1
    print("[verify] GATE PASSED -- Task 1.4 complete")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
