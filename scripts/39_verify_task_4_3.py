"""Task 4.3 / gate — verify the ablation.

Checks the ablation ARTIFACT and its internal consistency. It cannot re-run the SLM arms
(one of them takes ~an hour), so it verifies the properties that make the recorded numbers
trustworthy: every arm present, every arm scored over the same input, budgets monotone,
label-space conditions actually different, the model actually consulted, and the report
documenting the protocol honestly.

Usage:
    python scripts/39_verify_task_4_3.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR, REPORTS_DIR  # noqa: E402
from gnsr.eval.replay import DEFAULT_BUDGETS  # noqa: E402

ABLATION = PROCESSED_DIR / "ablation.json"
REPORT = REPORTS_DIR / "task_4_3_report.md"
ONLINE_ARM = "FULL_ONLINE"
OFFLINE_ARM = "FULL_OFFLINE"
FAST_ARMS = ("A", "S", "D", "RFKG")
EXPECTED_TRAIN_LABELS = 344


def main() -> int:
    checks: list[tuple[bool, str, str]] = []

    def add(ok: bool, name: str, detail: str = "") -> None:
        checks.append((bool(ok), name, detail))

    add(ABLATION.exists(), "ablation artifact written", ABLATION.name)
    if not ABLATION.exists():
        _emit(checks)
        return 1
    payload = json.loads(ABLATION.read_text(encoding="utf-8"))
    full = payload.get("full_corpus", {})
    sub = payload.get("offline_subsample", {})

    # --- every arm present, both conditions ---------------------------------
    for arm in (*FAST_ARMS, ONLINE_ARM):
        got = full.get(arm, {})
        add("open" in got and "closed" in got,
            f"full-corpus arm present: {arm}",
            "open+closed" if got else "MISSING")

    # --- metrics sane + budgets monotone ------------------------------------
    for arm, conds in sorted(full.items()):
        for cond, res in sorted(conds.items()):
            inrange = all(0.0 <= res[k] <= 1.0 for k in ("top1", "top3", "containment", "f1"))
            add(inrange, f"metrics in range: {arm}/{cond}",
                f"top1={res['top1']:.3f} contain={res['containment']:.3f}")
            at = {int(k): v for k, v in res["containment_at"].items()}
            vals = [at[k] for k in sorted(DEFAULT_BUDGETS)]
            add(vals == sorted(vals), f"containment@K monotone: {arm}/{cond}")

    # --- the label-space control actually did something ---------------------
    if "S" in full and "open" in full["S"] and "closed" in full["S"]:
        add(full["S"]["closed"]["label_space"] == EXPECTED_TRAIN_LABELS,
            "closed condition reports the train label space", str(EXPECTED_TRAIN_LABELS))
        add(full["S"]["open"]["label_space"] is None, "open condition has no label restriction")
        add(full["S"]["closed"]["top1"] >= full["S"]["open"]["top1"],
            "confining semantic retrieval to the train vocabulary does not hurt it",
            f"closed {full['S']['closed']['top1']:.3f} vs open {full['S']['open']['top1']:.3f}")

    # --- floors and baselines ------------------------------------------------
    if "A" in full and "open" in full["A"]:
        static = full["A"]["open"]
        add(static["ttp_per_session"] == 1.0,
            "static arm names exactly one technique per session", str(static["ttp_per_session"]))
        for arm in ("S", "D", "RFKG", ONLINE_ARM):
            res = full.get(arm, {}).get("open")
            if res:
                add(res["top1"] > static["top1"],
                    f"{arm} clears the static top-1 floor",
                    f"{res['top1']:.1%} vs {static['top1']:.1%}")

    # --- the SLM arm actually consulted a model -----------------------------
    on = full.get(ONLINE_ARM, {}).get("open", {})
    stats = (on.get("arm_metrics") or {}).get("slm") or {}
    add(bool(stats), "online SLM arm reports reasoner statistics", str(stats))
    add(stats.get("model_calls", 0) > 0,
        "the model was actually consulted (not a silent stub)",
        f"{stats.get('model_calls')} model calls")
    add(stats.get("cached_calls", 0) > 0,
        "the response cache served the repeated/closed pass",
        f"{stats.get('cached_calls')} cache hits")
    add(on.get("mean_latency_ms", 0) > 0,
        "online SLM latency is measured, not stubbed",
        f"{on.get('mean_latency_ms', 0):.0f} ms/obs")

    # --- offline protocol ----------------------------------------------------
    off = payload.get("offline_protocol", {})
    add(bool(off), "offline protocol recorded", str(off.get("sessions")) + " sessions")
    add(OFFLINE_ARM in sub, "offline SLM arm present")
    sub_arms = [a for a in ("A", "D", "RFKG", OFFLINE_ARM) if a in sub]
    add(len(sub_arms) >= 3, "comparison arms re-run on the offline subsample", str(sub_arms))
    obs_counts = {a: sub[a]["closed"]["observations"] for a in sub_arms if "closed" in sub[a]}
    add(len(set(obs_counts.values())) == 1,
        "offline comparison is like-for-like (identical observation counts)",
        str(sorted(set(obs_counts.values()))))

    # --- report --------------------------------------------------------------
    add(REPORT.exists() and REPORT.stat().st_size > 1500, "Task 4.3 report written", REPORT.name)
    text = REPORT.read_text(encoding="utf-8") if REPORT.exists() else ""
    low = text.lower()
    add("matched candidate budgets" in low, "report states the matched-budget basis")
    add("open vocabulary" in low and "closed vocabulary" in low,
        "report presents both label-space conditions")
    add("llama3.2" in low, "report names the online model")
    add("bonsai" in low, "report names the offline model")
    add("subsample" in low, "report documents the offline subsampling protocol")

    return _emit(checks)


def _emit(checks: list[tuple[bool, str, str]]) -> int:
    passed = sum(1 for ok, _, _ in checks if ok)
    width = max(len(nm) for _, nm, _ in checks)
    for ok, name, detail in checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name:<{width}}  {detail}")
    print(f"\n[verify] {passed}/{len(checks)} checks passed")
    if passed != len(checks):
        print("[verify] GATE FAILED")
        return 1
    print("[verify] GATE PASSED -- Task 4.3 complete")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
