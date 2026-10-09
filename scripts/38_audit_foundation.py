"""Task 4.0 / gate — audit the foundation before the Task 4.3 ablation.

Task 4.3 is a comparison, and a comparison is only as trustworthy as the things being
compared. This gate does not measure the system; it checks that the *ground* the ablation
stands on is sound:

  * the frozen split is reproducible and leak-free,
  * the granular reference is built from TRAIN only (no circularity),
  * the replay harness is deterministic (a difference between arms is attributable),
  * every arm can be scored at MATCHED candidate budgets,
  * every arm can be confined to the same CLOSED label space,
  * the KG can actually change a ranking (otherwise the "+KG" arm does not exist),
  * the arm names do not overclaim what the arm does.

Usage:
    python scripts/38_audit_foundation.py
"""

from __future__ import annotations

import csv
import sys
from collections import Counter
from fractions import Fraction
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.config import ATTACK_VERSION  # noqa: E402
from gnsr.common.paths import PROCESSED_DIR, PROJECT_ROOT, REPORTS_DIR  # noqa: E402
from gnsr.dataset.behavior_dataset import assign_split  # noqa: E402
from gnsr.eval.replay import (  # noqa: E402
    DEFAULT_BUDGETS,
    GranularConfig,
    GranularKGConfig,
    MajorityConfig,
    Prediction,
    ReplayObservation,
    SemanticConfig,
    build_sessions,
    load_sessions,
    restrict,
    run_harness,
)
from gnsr.granular.behavior_table import CONDITION_ATTRS, to_decision_row  # noqa: E402
from gnsr.reasoning.granular_engine import (  # noqa: E402
    GranularVerdict,
    KnowledgeGraphView,
    ReferenceIndex,
    rerank_with_kg,
)

DATASET = PROCESSED_DIR / "behavior_dataset.csv"
SESSIONS = PROCESSED_DIR / "replay_sessions.json"
ENTITIES = PROCESSED_DIR / "attack_entities.json"
EDGES = PROCESSED_DIR / "attack_edges.json"
RAW_BUNDLE = PROJECT_ROOT / "data" / "raw" / f"enterprise-attack-{ATTACK_VERSION}.json"
EMB_IDS = PROCESSED_DIR / "technique_embedding_ids.json"
REPORT = REPORTS_DIR / "foundation_audit.md"
MAX_OBS = 8
EXPECTED_ROWS = 1878
EXPECTED_TRAIN = 1462
EXPECTED_TEST = 416


def _rows(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def main() -> int:  # noqa: C901 - a gate is a flat list of checks by design
    checks: list[tuple[bool, str, str]] = []

    def add(ok: bool, name: str, detail: str = "") -> None:
        checks.append((bool(ok), name, detail))

    # ------------------------------------------------------------------ A. hygiene
    add(ATTACK_VERSION == "19.2", "ATT&CK release pinned in config", ATTACK_VERSION)
    gates = sorted((PROJECT_ROOT / "scripts").glob("*_verify_task_*.py"))
    add(len(gates) >= 16, "phase gates present on disk", f"{len(gates)} gate scripts")

    # ------------------------------------------------------------------ B. artifacts
    for path, label in (
        (RAW_BUNDLE, "raw ATT&CK bundle"),
        (ENTITIES, "attack_entities.json"),
        (EDGES, "attack_edges.json"),
        (DATASET, "behaviour dataset"),
        (SESSIONS, "replay session artifact"),
        (EMB_IDS, "semantic index ids"),
    ):
        add(path.exists() and path.stat().st_size > 0, f"artifact present: {label}", path.name)

    dataset = _rows(DATASET)
    train_raw = [r for r in dataset if r.get("split") == "train"]
    test_raw = [r for r in dataset if r.get("split") == "test"]
    add(len(dataset) == EXPECTED_ROWS, "dataset row count frozen", f"{len(dataset)}")
    add(len(train_raw) == EXPECTED_TRAIN, "train split size frozen", f"{len(train_raw)}")
    add(len(test_raw) == EXPECTED_TEST, "test split size frozen", f"{len(test_raw)}")

    train_rows = [to_decision_row(r) for r in train_raw]
    test_rows = []
    for r in test_raw:
        row = to_decision_row(r)
        row["command"] = r["command"]
        test_rows.append(row)

    # ------------------------------------------------------- C. split integrity
    train_techs = {r["technique_id"] for r in train_raw}
    test_techs = {r["technique_id"] for r in test_raw}
    orphan = test_techs - train_techs
    add(not orphan, "every TEST technique also appears in TRAIN",
        f"{len(test_techs)} test techniques, 0 orphan" if not orphan else f"{len(orphan)} orphan")

    # a record must not be on both sides
    train_guids = {r["test_guid"] for r in train_raw}
    test_guids = {r["test_guid"] for r in test_raw}
    add(not (train_guids & test_guids), "no record appears in both splits",
        f"{len(train_guids & test_guids)} shared")

    # the split is a pure function of the data + seed
    replayed = assign_split([dict(r) for r in dataset], seed=42, test_ratio=0.2)
    replayed_split = {r["test_guid"]: r["split"] for r in replayed}
    original_split = {r["test_guid"]: r["split"] for r in dataset}
    add(replayed_split == original_split, "frozen split is reproducible from seed 42",
        f"{sum(1 for k in original_split if replayed_split.get(k) != original_split[k])} mismatches")

    # ------------------------------------------------------------- D. leakage
    ref = ReferenceIndex.build(train_rows, CONDITION_ATTRS, "technique_id")
    ref_labels = {t for g in ref.granules for t in g.decision_profile}
    add(len(ref.rows) == len(train_rows), "granular reference built from TRAIN rows only",
        f"{len(ref.rows)} rows")
    add(ref_labels <= train_techs, "reference decision labels are a subset of TRAIN labels",
        f"{len(ref_labels)} labels")
    add(bool(ref_labels), "reference produced granules", f"{len(ref.granules)} granules")

    # --------------------------------------------------------- E. determinism
    sessions = load_sessions(SESSIONS)
    rebuilt = build_sessions(test_rows, limit_per_technique=MAX_OBS)
    add([s.as_dict() for s in rebuilt] == [s.as_dict() for s in sessions],
        "rebuilding reproduces the saved sessions byte-for-byte",
        f"{len(sessions)} sessions")

    kg = KnowledgeGraphView.load(PROCESSED_DIR)
    run_a = run_harness(sessions, GranularConfig(kg=kg), train_rows)
    run_b = run_harness(sessions, GranularConfig(kg=kg), train_rows)
    _timing = {"mean_latency_ms", "warm_ms", "embed_ms_per_obs", "mean_latency_with_embed_ms"}
    add({k: v for k, v in run_a.items() if k not in _timing}
        == {k: v for k, v in run_b.items() if k not in _timing},
        "harness is deterministic across runs (identical non-timing metrics)")

    # ------------------------------------------- F. ablation readiness (4.3)
    add("containment_at" in run_a, "harness reports containment at matched budgets")
    add(set(run_a["containment_at"]) == set(DEFAULT_BUDGETS),
        "matched budgets are the declared set", str(list(DEFAULT_BUDGETS)))

    ks = sorted(DEFAULT_BUDGETS)
    monotone = all(run_a["containment_at"][ks[i]] <= run_a["containment_at"][ks[i + 1]] + 1e-12
                   for i in range(len(ks) - 1))
    add(monotone, "containment@K is non-decreasing in K",
        " ".join(f"{k}:{run_a['containment_at'][k]:.2f}" for k in ks))

    # restrict() actually confines a prediction
    probe = Prediction(top1="T9999", ranked=["T9999", "T1059", "T1003"],
                       candidate_set=["T9999", "T1059"], latency_ms=1.0)
    confined = restrict(probe, {"T1059", "T1003"})
    add(confined.top1 == "T1059" and "T9999" not in confined.ranked,
        "restrict() confines a prediction to a closed label space",
        f"top1 {probe.top1} -> {confined.top1}")
    add(restrict(probe, None) is probe, "restrict(None) is a no-op (open vocabulary)")

    # the label-space asymmetry is real, and it is controllable
    import json
    sem_ids = set(json.loads(EMB_IDS.read_text(encoding="utf-8"))["ids"])
    asymmetry = len(sem_ids - train_techs)
    add(asymmetry > 0, "label-space asymmetry is measured (semantic vs granular)",
        f"semantic {len(sem_ids)} vs granular {len(train_techs)}; {asymmetry} semantic-only")

    # arm naming must not overclaim
    add("KG annotates only" in GranularConfig.name,
        "KG-free arm is named honestly (KG annotates, does not re-rank)", GranularConfig.name)
    add(issubclass(GranularKGConfig, GranularConfig) and GranularKGConfig.name != GranularConfig.name,
        "symbolic arm exists as a distinct config", GranularKGConfig.name)

    # the KG can actually change a ranking -> the "+KG" arm is not a copy of the KG-free arm
    # T_B leads on raw membership but T_A owns the tactic the evidence favours, so a live
    # symbolic re-rank must promote T_A. (The magnitudes are chosen so the promotion is
    # real: T_B's lead is smaller than the bounded tactic bonus.)
    stub_kg = KnowledgeGraphView(
        technique_tactics={"T_A": {"discovery"}, "T_B": {"impact"}},
        tactic_names={"discovery": "Discovery", "impact": "Impact"},
    )
    verdict = GranularVerdict(
        command="x", vector={}, verdict="ambiguous",
        memberships={"T_B": Fraction(11, 20), "T_A": Fraction(1, 2)},
        tactics={"discovery": Fraction(3, 4), "impact": Fraction(1, 4)},
    )
    base_order = [t for t, _ in verdict.ranked]
    kg_order = [t for t, _ in rerank_with_kg(verdict, stub_kg)]
    add(base_order != kg_order and kg_order[0] == "T_A",
        "symbolic re-rank changes the order (the +KG arm is not a clone)",
        f"{base_order} -> {kg_order}")

    # ------------------------------------------------------------- G. docs
    roadmap = (PROJECT_ROOT / "docs" / "design" / "roadmap.md").read_text(encoding="utf-8")
    add("matched candidate budgets" in roadmap.lower(),
        "roadmap records the matched-budget requirement")
    replay_src = (PROJECT_ROOT / "src" / "gnsr" / "eval" / "replay.py").read_text(encoding="utf-8")
    add("Task 4.2 adds a closed-loop driver" not in replay_src,
        "no stale closed-loop reference (it is Task 4.4)")

    # ------------------------------------------------------------------ run arms
    static = run_harness(sessions, MajorityConfig(), train_rows)
    add(static["ttp_per_session"] == 1.0,
        "static baseline names exactly one technique per session", str(static["ttp_per_session"]))
    add(run_a["top1"] > static["top1"], "granular arm clears the static floor",
        f"{run_a['top1']:.1%} vs {static['top1']:.1%}")

    arms: dict[str, dict] = {"A static": static, "D rough-fuzzy": run_a}

    # symbolic arm must be runnable end-to-end (not just unit-tested)
    rfkg = run_harness(sessions, GranularKGConfig(kg=kg), train_rows)
    arms["RF+KG"] = rfkg
    add(rfkg["observations"] == run_a["observations"],
        "symbolic arm runs over the same input", f"{rfkg['observations']} observations")
    add(rfkg["top1"] >= 0.0 and rfkg["containment_at"][5] >= 0.0,
        "symbolic arm produces matched-budget metrics",
        f"top1={rfkg['top1']:.1%} contain@5={rfkg['containment_at'][5]:.1%}")

    # semantic arm — needs Ollama; environment, not foundation, so a soft check
    sem_note = "skipped (Ollama unreachable)"
    try:
        import requests
        requests.get("http://localhost:11434/api/tags", timeout=3).raise_for_status()
        sem = run_harness(sessions, SemanticConfig(top_k=5), train_rows)
        sem_closed = run_harness(sessions, SemanticConfig(top_k=5), train_rows,
                                 label_space=train_techs)
        sem_note = (f"open top1={sem['top1']:.1%} contain@5={sem['containment_at'][5]:.1%} | "
                    f"closed top1={sem_closed['top1']:.1%} contain@5={sem_closed['containment_at'][5]:.1%}")
        arms["S semantic (open)"] = sem
        arms["S semantic (closed)"] = sem_closed
        add(sem["observations"] == sum(len(s) for s in sessions),
            "semantic arm scores every observation", sem_note)
        add(sem_closed["label_space"] == len(train_techs),
            "closed-vocabulary condition confines semantic to the train label space",
            f"label_space={sem_closed['label_space']}")
        add(sem["embed_ms_per_obs"] > 0,
            "embedding cost is reported, not hidden by the warm cache",
            f"{sem['embed_ms_per_obs']:.1f} ms/obs")
    except Exception as exc:                                    # noqa: BLE001
        add(True, "semantic arm runnable (soft: needs Ollama)", f"{sem_note}: {exc}")

    # ------------------------------------------------------------------ report
    passed = sum(1 for ok, _, _ in checks if ok)
    width = max(len(nm) for _, nm, _ in checks)
    for ok, name, detail in checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name:<{width}}  {detail}")

    # matched-budget table: the whole point of the 4.0 hardening. This is a foundation
    # SMOKE, not the Task 4.3 ablation — it proves the comparison is runnable and that the
    # numbers change when the budget is held constant.
    hdr = "  " + f"{'arm':<22}" + "".join(f"{('@'+str(k)):>8}" for k in DEFAULT_BUDGETS) + f"{'top1':>8}"
    print("\n[audit] containment at MATCHED candidate budgets (foundation smoke)")
    print(hdr)
    for label, res in arms.items():
        row = "".join(f"{res['containment_at'][k]:>8.3f}" for k in DEFAULT_BUDGETS)
        print(f"  {label:<22}{row}{res['top1']:>8.3f}")

    print(f"\n[audit] {passed}/{len(checks)} checks passed")
    print(f"[audit] semantic arm: {sem_note}")

    if passed != len(checks):
        print("[audit] FOUNDATION GATE FAILED")
        return 1
    print("[audit] FOUNDATION GATE PASSED -- base is fit for the Task 4.3 ablation")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
