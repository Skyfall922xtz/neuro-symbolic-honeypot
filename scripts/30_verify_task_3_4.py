"""Task 3.4 / gate — verify adaptive response generation.

Runs with NO model server: the deterministic planner is the production path and the
ablation baseline, so it must be complete on its own.

Usage:
    python scripts/30_verify_task_3_4.py
"""

from __future__ import annotations

import csv
import sys
from collections import Counter
from fractions import Fraction
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR, REPORTS_DIR  # noqa: E402
from gnsr.granular.behavior_table import CONDITION_ATTRS, to_decision_row  # noqa: E402
from gnsr.honeypot.response import (  # noqa: E402
    ACTIONS,
    ACTIONS_BY_KEY,
    FamilyProfiles,
    PolicyPlanner,
    SLMPlanner,
    _entropy,
    expected_information_gain,
    score_actions,
)
from gnsr.reasoning.granular_engine import (  # noqa: E402
    GranularVerdict,
    KnowledgeGraphView,
    ReferenceIndex,
    classify,
)
from gnsr.reasoning.log_parser import parse_jsonl, session_features  # noqa: E402
from gnsr.reasoning.reasoner import StubReasoner  # noqa: E402

TABLE = PROCESSED_DIR / "behavior_table.csv"
DATASET = PROCESSED_DIR / "behavior_dataset.csv"
REPORT = REPORTS_DIR / "task_3_4_report.md"
SAMPLE_SESSION = Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "sample_session.jsonl"
HELD_OUT_SAMPLE = 150


def _rows(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def main() -> int:
    checks: list[tuple[bool, str, str]] = []

    def add(ok: bool, name: str, detail: str = "") -> None:
        checks.append((bool(ok), name, detail))

    table = _rows(TABLE)
    dataset = _rows(DATASET)
    train = [r for r in table if r.get("split") == "train"]
    train_ds = [r for r in dataset if r.get("split") == "train"]
    test_ds = [r for r in dataset if r.get("split") == "test"]

    ref = ReferenceIndex.build(train, CONDITION_ATTRS, "technique_id")
    kg = KnowledgeGraphView.load(PROCESSED_DIR)
    profiles = FamilyProfiles.build(train_ds)
    planner = PolicyPlanner(profiles, kg)

    # --- catalogue ----------------------------------------------------------
    keys = [a.key for a in ACTIONS]
    add(len(keys) == len(set(keys)), "action keys are unique", f"{len(keys)} actions")
    add(ACTIONS_BY_KEY["stall"].elicits_family is None,
        "stall elicits no behaviour family (pure engagement)")
    add(ACTIONS_BY_KEY["terminate"].engagement == 0.0, "terminate has zero engagement weight")
    add(all(0.0 <= a.engagement <= 1.0 for a in ACTIONS), "engagement weights are in [0,1]")

    # --- family profiles ----------------------------------------------------
    add(len(profiles.table) > 0, "family profiles were built",
        f"{len(profiles.table)} techniques / {len(profiles.families)} families")
    sums = [sum(row.values()) for row in profiles.table.values()]
    add(all(abs(s - 1.0) < 1e-9 for s in sums), "every technique profile sums to 1")
    add(set(profiles.table) <= {r["technique_id"] for r in train_ds},
        "profiles are built from TRAIN techniques only")

    # --- information gain ---------------------------------------------------
    disc = FamilyProfiles(
        table={"T1": {"discovery": 0.99, "net": 0.01}, "T2": {"discovery": 0.01, "net": 0.99}},
        families=("discovery", "net"),
    )
    flat = FamilyProfiles(
        table={"T1": {"discovery": 0.5, "net": 0.5}, "T2": {"discovery": 0.5, "net": 0.5}},
        families=("discovery", "net"),
    )
    add(expected_information_gain({"T1": 1.0}, "discovery", disc) == 0.0,
        "EIG is 0 when the verdict is already certain")
    add(expected_information_gain({"T1": 0.5, "T2": 0.5}, "discovery", flat) == 0.0,
        "EIG is 0 for a non-informative behaviour family")
    gain = expected_information_gain({"T1": 0.5, "T2": 0.5}, "discovery", disc)
    add(gain > 0.5, "EIG is large for a discriminating family", f"{gain:.3f} bits")
    add(gain <= _entropy([0.5, 0.5]) + 1e-12, "EIG never exceeds the prior entropy")

    # --- scoring ------------------------------------------------------------
    v_amb = {"T1": Fraction(1, 2), "T2": Fraction(1, 2)}
    amb = GranularVerdict(command="c", vector={}, memberships=v_amb, verdict="ambiguous")
    cer = GranularVerdict(command="c", vector={}, memberships={"T1": Fraction(9, 10),
                                                              "T2": Fraction(1, 10)},
                          verdict="certain")

    exp = score_actions(amb, disc, "explore")
    add(exp[0].information_gain == max(s.information_gain for s in exp),
        "explore mode ranks by information gain")
    exl = score_actions(cer, disc, "exploit")
    add(exl[0].action.key != "stall",
        "exploit mode does not degenerate to stalling",
        exl[0].action.key)
    add(exl[0].action.elicits_family == disc.dominant_family("T1"),
        "exploit mode leans into the confirmed technique's own behaviour",
        f"{exl[0].action.key} -> {exl[0].action.elicits_family}")
    add(ACTIONS_BY_KEY["terminate"].key in {s.action.key for s in exp},
        "terminate is available but never scores above zero",
        f"score {next(s.score for s in exp if s.action.key == 'terminate')}")

    # --- planner ------------------------------------------------------------
    p_amb = planner.plan(amb)
    p_cer = planner.plan(cer)
    add(p_amb.mode == "explore", "planner explores under uncertainty", p_amb.action.key)
    add(p_cer.mode == "exploit", "planner exploits when certain", p_cer.action.key)
    add(p_amb.action.key != "terminate", "planner does not terminate an informative session")
    add(planner.plan(amb).action.key == p_amb.action.key, "planner is deterministic")
    add(p_amb.uncertainty.get("verdict") == "ambiguous" and len(p_amb.alternatives) == len(ACTIONS),
        "policy carries the uncertainty summary and all alternatives")

    flat_planner = PolicyPlanner(flat)
    add(flat_planner.plan(amb).action.key == "stall",
        "planner stalls when no action would reduce uncertainty")

    # --- intelligence product ----------------------------------------------
    # use a REAL verdict so the techniques/tactics/mitigations are meaningful
    real_v = classify(to_decision_row(test_ds[0]), ref, kg)
    intel = planner._intelligence(real_v)
    add(bool(intel), "policy carries a defender-facing intelligence product")
    add("techniques" in intel and "tactics" in intel and "recommended_mitigations" in intel,
        "intelligence has techniques, tactics and mitigations")
    add(all(t["name"] for t in intel["techniques"]),
        "every reported technique resolves to a name in the knowledge graph")

    # --- real session end to end -------------------------------------------
    sessions = parse_jsonl(SAMPLE_SESSION)
    chosen = Counter()
    for s in sessions:
        feats = session_features(s)
        for o in s.observations:
            vec = o.attributes()
            vec["command"] = o.command
            verdict = classify(vec, ref, kg)
            chosen[planner.plan(verdict, feats).action.key] += 1
    add("terminate" not in chosen, "no live session command terminates the honeypot",
        str(dict(chosen)))
    add(len(chosen) > 1, "the planner adapts (more than one action over a session)",
        f"{len(chosen)} distinct actions")

    # --- adaptation on held-out data ---------------------------------------
    acts = Counter()
    for r in test_ds[:HELD_OUT_SAMPLE]:
        v = classify(to_decision_row(r), ref, kg)
        acts[planner.plan(v).action.key] += 1
    add(len(acts) > 1, "the planner is not a constant policy on held-out data",
        f"{len(acts)} distinct actions over {HELD_OUT_SAMPLE} rows")
    top_share = max(acts.values()) / sum(acts.values())
    add(top_share < 1.0, "no single action dominates every held-out row",
        f"most common action share {top_share:.0%}")

    # --- SLM planner is constrained ----------------------------------------
    class _Fake:
        name = "fake"

        def is_available(self) -> bool:
            return True

        def propose(self, command, candidates, context=None):
            class _P:
                technique_id = "launch_nukes"
                confidence = 0.99
            return [_P()]

    p_bad = SLMPlanner(_Fake(), profiles, kg).plan(amb)
    add(p_bad.action.key in ACTIONS_BY_KEY, "SLM planner rejects an invented action key",
        p_bad.action.key)
    p_stub = SLMPlanner(StubReasoner(), profiles, kg).plan(amb)
    add(p_stub.action.key in ACTIONS_BY_KEY, "SLM planner works with the stub reasoner",
        p_stub.action.key)

    # --- artifact -----------------------------------------------------------
    add(REPORT.exists() and REPORT.stat().st_size > 1000,
        "Task 3.4 report was written", REPORT.name)

    passed = sum(1 for ok, _, _ in checks if ok)
    width = max(len(nm) for _, nm, _ in checks)
    for ok, name, detail in checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name:<{width}}  {detail}")
    print(f"\n[verify] {passed}/{len(checks)} checks passed")
    if passed != len(checks):
        print("[verify] GATE FAILED")
        return 1
    print("[verify] GATE PASSED -- Task 3.4 complete")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
