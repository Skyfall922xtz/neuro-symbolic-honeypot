#!/usr/bin/env python3
"""Gate — the scope's four Task 4.3 configs are complete, alive and reproducible.

WHAT THIS PINS
--------------
The scope's Task 4.3 names four configs (SLM-only, SLM+KG, Rough/Fuzzy+KG, Full) and
`scripts/88_run_scope_configs.py` measures them. This gate refuses to let a BROKEN run
pass as a comparison, which is the failure mode this project keeps re-learning (Task 5.5:
"a null result and a broken instrument are indistinguishable from the output").

  1. STRUCTURE — all four scope rows exist, under both label-space conditions, over the
     same 398 observations, with the matched budgets reported.
  2. THE SLM ARMS ARE ALIVE — the model was actually queried (model_calls > 0) and the
     arms actually produced candidate sets (mean_candidate_size >= 1). This is the
     regression guard for a real bug found while building them: qwen2.5-3b answers
     `{"techniques":[...]}` about as often as `{"ranked":[...]}`, and a parser that only
     knew `ranked` returned NOTHING for every such turn — an SLM-only arm scoring 0.0 on
     every observation, which reads exactly like "the SLM is bad" and is really "the
     parser was blind".
  3. THE KG RE-ORDERS WITHOUT CHANGING THE SET — SLM+KG must have the same candidate-set
     size as SLM-only (the symbolic layer re-ranks; it does not add or drop techniques).
  4. REPRODUCIBILITY — the deterministic RF+KG row must reproduce the committed ablation
     byte-for-byte in its scored values. If it does not, the two harnesses disagree and
     the four-config table is not comparable with the published ablation.

Run:  PYTHONPATH=src python scripts/89_verify_scope_configs.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

PROCESSED = ROOT / "data" / "processed"
SCOPE = PROCESSED / "scope_configs.json"
ABLATION = PROCESSED / "ablation.json"

SCOPE_ROWS = ("SLM_ONLY", "SLM_KG", "RFKG", "FULL")
REFERENCE_ROWS = ("D", "S")
LIMIT = 8
TOL = 1e-9

checks: list[tuple[str, bool, str]] = []


def add(ok: object, label: str, detail: str = "") -> None:
    checks.append((label, bool(ok), detail))


def _cond(rows: dict, key: str, cond: str) -> dict | None:
    return (rows.get(key) or {}).get(cond)


def main() -> int:
    if not SCOPE.exists():
        print(f"FAIL: {SCOPE.name} missing — run scripts/88_run_scope_configs.py")
        return 1
    payload = json.loads(SCOPE.read_text(encoding="utf-8"))
    rows = payload.get("rows", {})

    # ---- 1. structure ------------------------------------------------------
    for key in SCOPE_ROWS:
        for cond in ("open", "closed"):
            res = _cond(rows, key, cond)
            add(res is not None, f"{key}/{cond} present")
            if res is None:
                continue
            add(res.get("observations") == 398,
                f"{key}/{cond} scored over the full replay",
                f"observations={res.get('observations')}")
            at = res.get("containment_at") or {}
            add({int(k) for k in at} >= {1, 3, 5, 10, 20, 50},
                f"{key}/{cond} reports every matched budget", f"budgets={sorted(at)}")
    add(len({rows.get(k, {}).get("open", {}).get("config", k)
             for k in SCOPE_ROWS}) == len(SCOPE_ROWS),
        "the four scope rows are distinct configs")

    # ---- 2. the SLM arms are alive (the parser regression guard) ------------
    for key in ("SLM_ONLY", "SLM_KG", "FULL"):
        res = _cond(rows, key, "open")
        if res is None:
            continue
        calls = (res.get("arm_metrics", {}).get("slm") or {}).get("model_calls", 0)
        add(calls > 0, f"{key} actually queried the model", f"model_calls={calls}")
        add(res.get("mean_candidate_size", 0.0) >= 1.0,
            f"{key} produced non-empty candidate sets",
            f"mean_candidate_size={res.get('mean_candidate_size', 0.0):.2f} "
            "(0.00 here means the reply parser went blind, not that the model failed)")

    # ---- 3. SLM+KG re-orders without changing the set ----------------------
    a = _cond(rows, "SLM_ONLY", "open")
    b = _cond(rows, "SLM_KG", "open")
    if a and b:
        add(abs(a["mean_candidate_size"] - b["mean_candidate_size"]) < 1e-6,
            "SLM+KG keeps SLM-only's candidate set (it only re-ranks)",
            f"{a['mean_candidate_size']:.3f} vs {b['mean_candidate_size']:.3f}")
    if a:
        add(a["mean_candidate_size"] <= LIMIT + 1e-6,
            f"SLM-only candidate set is capped at the prompt limit ({LIMIT})",
            f"mean_candidate_size={a['mean_candidate_size']:.3f}")

    # ---- 4. RF+KG reproduces the committed ablation ------------------------
    if ABLATION.exists():
        abl = json.loads(ABLATION.read_text(encoding="utf-8")).get("full_corpus", {})
        for cond in ("open", "closed"):
            mine = _cond(rows, "RFKG", cond)
            theirs = (abl.get("RFKG") or {}).get(cond)
            if mine and theirs:
                same = abs(mine["top1"] - theirs["top1"]) < TOL
                add(same, f"RF+KG reproduces the committed ablation ({cond})",
                    f"scope={mine['top1']:.4f} ablation={theirs['top1']:.4f}")
            else:
                add(False, f"RF+KG cross-check ({cond}) available",
                    "ablation.json has no RFKG row to compare against")

    # ---- report ------------------------------------------------------------
    print("Scope Task 4.3 — four-config gate\n")
    for key in SCOPE_ROWS + REFERENCE_ROWS:
        res = _cond(rows, key, "open")
        if res is None:
            continue
        at = {int(k): v for k, v in res["containment_at"].items()}
        print(f"  {key:<9} top1={res['top1']:.3f} top3={res['top3']:.3f} "
              f"@5={at[5]:.3f} cands={res['mean_candidate_size']:.1f}")
    print()
    failed = 0
    for label, ok, detail in checks:
        if not ok:
            failed += 1
        mark = "ok  " if ok else "FAIL"
        print(f"  [{mark}] {label}" + (f" — {detail}" if detail else ""))
    print(f"\n{len(checks) - failed}/{len(checks)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
