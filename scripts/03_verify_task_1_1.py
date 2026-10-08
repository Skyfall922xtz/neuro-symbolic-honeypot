"""Task 1.1 / Step 4 CLI — verification gate.

Re-parses the pinned bundle and runs the full check battery. Exits 0 iff every
check passes; exits 1 otherwise. This is the gate that must pass before Task 1.2.

Usage:
    python scripts/03_verify_task_1_1.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR, RAW_DIR  # noqa: E402
from gnsr.common import config  # noqa: E402
from gnsr.kg.parse_attack import parse_bundle  # noqa: E402
from gnsr.kg.verify import run_checks  # noqa: E402


def _load_parsed() -> dict:
    raw = RAW_DIR / config.ATTACK_BUNDLE_FILENAME
    if raw.exists():
        print(f"[verify] parsing raw bundle: {raw.name}")
        return parse_bundle(json.loads(raw.read_text(encoding="utf-8")))
    print("[verify] raw bundle missing -- falling back to processed artifacts")
    return {
        "counts": json.loads((PROCESSED_DIR / "attack_counts.json").read_text(encoding="utf-8")),
        "entities": json.loads((PROCESSED_DIR / "attack_entities.json").read_text(encoding="utf-8")),
        "edges": json.loads((PROCESSED_DIR / "attack_edges.json").read_text(encoding="utf-8")),
    }


def main() -> int:
    checks = run_checks(_load_parsed())
    passed = sum(1 for c in checks if c["ok"])
    width = max(len(c["name"]) for c in checks)
    for c in checks:
        mark = "PASS" if c["ok"] else "FAIL"
        print(f"  [{mark}] {c['name']:<{width}}  {c['detail']}")
    print(f"\n[verify] {passed}/{len(checks)} checks passed")
    if passed != len(checks):
        print("[verify] GATE FAILED -- do not proceed to Task 1.2")
        return 1
    print("[verify] GATE PASSED -- Task 1.1 complete")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
