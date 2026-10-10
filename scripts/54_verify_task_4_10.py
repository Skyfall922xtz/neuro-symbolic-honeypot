#!/usr/bin/env python3
"""Task 4.10 gate — the temporal intent study must exist and report honestly.

The point of this gate is that the study produced a NEGATIVE result, and a gate
that only checked "the artifact exists" would happily pass while the report
quietly dropped it. So the checks assert the honest findings are present, not
just that the code ran.

Note: locals are named `*_data` rather than `gnsr` because a local named `gnsr`
shadows the importable `gnsr` package and makes f-string references to it raise
NameError in this environment.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data" / "processed" / "temporal_intent.json"
REPORT = ROOT / "reports" / "task_4_10_temporal_intent.md"
TEMPORAL_SRC = ROOT / "src" / "gnsr" / "honeypot" / "temporal.py"

checks: list[tuple[bool, str, str]] = []


def add(ok: object, label: str, detail: str = "") -> None:
    checks.append((bool(ok), label, detail))


def _emit(rows: list[tuple[bool, str, str]]) -> int:
    passed = sum(1 for ok, _, _ in rows if ok)
    for ok, label, detail in rows:
        print(f"  [{'PASS' if ok else 'FAIL'}] {label}" + (f" — {detail}" if detail else ""))
    print(f"\n{passed}/{len(rows)} checks passed")
    return 0 if passed == len(rows) else 1


def main() -> int:
    add(TEMPORAL_SRC.exists(), "temporal estimator module present", TEMPORAL_SRC.name)
    add(OUT.exists(), "study artifact written", OUT.name)
    if not OUT.exists():
        return _emit(checks)

    data = json.loads(OUT.read_text(encoding="utf-8"))
    turns = data.get("turns", [])

    add(len(turns) == 13, "scripted session recorded", f"{len(turns)}/13")

    # --- the mechanism: intent is no longer a per-command lookup ------------
    session = [t["session_tactic"] for t in turns]
    add(len(set(session)) > 1, "session intent is not frozen",
        f"{len(set(session))} distinct values")
    add(turns[-1]["transitions"] >= 1, "phase change detected",
        f"{turns[-1]['transitions']} transitions")
    add(any(t["phase_age"] > 1 for t in turns), "phase age is tracked",
        f"max {max(t['phase_age'] for t in turns)}")
    add(any(t["support"] > 1 for t in turns), "support grows with the session",
        f"max {max(t['support'] for t in turns)}")

    # --- confidence is reported and is honestly LOW ------------------------
    confs = [t["confidence"] for t in turns]
    add(all(0.0 <= c <= 1.0 for c in confs), "confidence is a probability",
        f"range {min(confs):.3f}-{max(confs):.3f}")
    add(max(confs) < 0.5, "confidence stays low (the belief really is weak)",
        f"max {max(confs):.3f}")

    # --- the negative result must be IN the report -------------------------
    text = REPORT.read_text(encoding="utf-8").lower() if REPORT.exists() else ""
    add(REPORT.exists() and REPORT.stat().st_size > 2000, "report written", REPORT.name)
    for phrase in ("what does not work", "base-rate", "the bottleneck is the per-command",
                   "prior correction", "high-interaction", "limitations"):
        add(phrase in text, f"report states: {phrase}")

    # --- the honest comparison is stated, and is not favourable ------------
    add("62%" in text and "23%" in text,
        "report states both accuracies", "per-command 62%, session 23%")
    add("aggregation made intent *stable*" in text or "aggregation made intent" in text,
        "report says aggregation improved stability, not accuracy")

    # --- the mechanism actually fixed the reported defects -----------------
    src = TEMPORAL_SRC.read_text(encoding="utf-8")
    add("step_decay" in src and "time_constant" in src,
        "both decay channels implemented (commands + wall clock)")
    add("UNWEIGHTED" in src, "phase window is documented as unweighted")

    return _emit(checks)


if __name__ == "__main__":
    sys.exit(main())
