"""Task 4.1 / gate — verify the deterministic replay harness.

Usage:
    python scripts/37_verify_task_4_1.py
"""

from __future__ import annotations

import csv
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR, REPORTS_DIR  # noqa: E402
from gnsr.eval.replay import (  # noqa: E402
    GranularConfig,
    MajorityConfig,
    build_sessions,
    load_sessions,
    run_harness,
    save_sessions,
)
from gnsr.granular.behavior_table import to_decision_row  # noqa: E402
from gnsr.reasoning.granular_engine import KnowledgeGraphView  # noqa: E402

DATASET = PROCESSED_DIR / "behavior_dataset.csv"
SESSIONS = PROCESSED_DIR / "replay_sessions.json"
REPORT = REPORTS_DIR / "task_4_1_report.md"
MAX_OBS = 8


def _rows(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def main() -> int:
    checks: list[tuple[bool, str, str]] = []

    def add(ok: bool, name: str, detail: str = "") -> None:
        checks.append((bool(ok), name, detail))

    dataset = _rows(DATASET)
    test_raw = [r for r in dataset if r.get("split") == "test"]
    test_rows = []
    for r in test_raw:
        row = to_decision_row(r)
        row["command"] = r["command"]
        test_rows.append(row)
    train_rows = [to_decision_row(r) for r in dataset if r.get("split") == "train"]

    # --- artifact ------------------------------------------------------------
    add(SESSIONS.exists(), "replay session artifact written", SESSIONS.name)
    sessions = load_sessions(SESSIONS)
    add(len(sessions) > 0, "sessions load back", f"{len(sessions)} sessions")
    add(all(len(s.observations) > 0 for s in sessions), "no empty session")
    add(all(o.technique_id == s.technique_id for s in sessions for o in s.observations),
        "every observation carries its session's ground-truth technique")

    # --- determinism (the whole point) --------------------------------------
    rebuilt = build_sessions(test_rows, limit_per_technique=MAX_OBS)
    add([s.as_dict() for s in rebuilt] == [s.as_dict() for s in sessions],
        "rebuilding produces byte-identical sessions")
    add([s.session_id for s in sessions] == sorted(s.session_id for s in sessions),
        "session order is deterministic (sorted)")

    # --- cap respected -------------------------------------------------------
    add(all(len(s) <= MAX_OBS for s in sessions),
        f"session length capped at {MAX_OBS}",
        f"max {max(len(s) for s in sessions)}")

    # --- harness runs and returns sane metrics ------------------------------
    kg = KnowledgeGraphView.load(PROCESSED_DIR)
    static = run_harness(sessions, MajorityConfig(), train_rows)
    gran = run_harness(sessions, GranularConfig(kg=kg), train_rows)

    for res in (static, gran):
        ok = (0.0 <= res["top1"] <= 1.0 and 0.0 <= res["top3"] <= 1.0
              and 0.0 <= res["containment"] <= 1.0 and 0.0 <= res["f1"] <= 1.0)
        add(ok, f"metrics in range: {res['config']}",
            f"top1={res['top1']:.3f} contain={res['containment']:.3f}")
        add(res["observations"] == sum(len(s) for s in sessions),
            f"all observations scored: {res['config']}", str(res["observations"]))

    # --- the static baseline really is the floor ----------------------------
    add(static["ttp_per_session"] == 1.0,
        "static baseline names exactly one technique per session",
        str(static["ttp_per_session"]))
    add(abs(static["containment"] - static["top1"]) < 1e-9,
        "static baseline's candidate set is a single constant")

    # --- the granular arm clears the floor ----------------------------------
    add(gran["top1"] > static["top1"],
        "granular arm beats the static baseline on top-1",
        f"{gran['top1']:.1%} vs {static['top1']:.1%}")
    add(gran["containment"] > static["containment"] * 5,
        "granular containment is far above the static floor",
        f"{gran['containment']:.1%} vs {static['containment']:.1%}")

    # --- latency is actually measured ---------------------------------------
    add(gran["mean_latency_ms"] > 0,
        "granular latency is measured, not stubbed",
        f"{gran['mean_latency_ms']:.2f} ms")

    # --- no leakage ----------------------------------------------------------
    train_techs = {r["technique_id"] for r in train_rows}
    test_techs = {s.technique_id for s in sessions}
    add(bool(test_techs), "test techniques present", f"{len(test_techs)}")
    add(len(test_techs & train_techs) > 0,
        "test techniques overlap train (both sides of the frozen split)",
        f"{len(test_techs & train_techs)} shared")

    # --- report --------------------------------------------------------------
    add(REPORT.exists() and REPORT.stat().st_size > 1000,
        "Task 4.1 report written", REPORT.name)
    text = REPORT.read_text(encoding="utf-8") if REPORT.exists() else ""
    add("open loop" in text.lower(),
        "report states the open-loop limitation honestly")
    add("Task 4.2" in text, "report names the closed-loop follow-up")

    passed = sum(1 for ok, _, _ in checks if ok)
    width = max(len(nm) for _, nm, _ in checks)
    for ok, name, detail in checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name:<{width}}  {detail}")
    print(f"\n[verify] {passed}/{len(checks)} checks passed")
    if passed != len(checks):
        print("[verify] GATE FAILED")
        return 1
    print("[verify] GATE PASSED -- Task 4.1 complete")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
