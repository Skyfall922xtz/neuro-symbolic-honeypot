"""Task 4.3 — the ablation. Run every arm over identical input, at matched budgets.

WHY THIS SCRIPT IS STAGED
-------------------------
Two of the six arms call a language model, and they cannot be run the same way:

* **online** — `llama3.2:3b` served by the already-running Ollama. Fast enough to sweep the
  whole replay (398 observations).
* **offline** — Ternary-Bonsai-2-27B at ~4 tok/s. Cannot sweep the replay; runs on a
  DETERMINISTIC subsample, and the arms it is compared against are re-run on that same
  subsample so the comparison stays like-for-like.

Every model reply is memoised by `CachedReasoner` into `data/processed/slm_cache_*.json`,
so the model is asked each distinct question once and the recorded answers become committed
evidence — a re-run replays them instead of quietly producing different ones.

Usage:
    python scripts/40_run_ablation.py --arms A,S,D,RFKG
    python scripts/40_run_ablation.py --arms FULL_ONLINE
    python scripts/40_run_ablation.py --arms FULL_OFFLINE --offline-sessions 24
    python scripts/40_run_ablation.py --report
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR, REPORTS_DIR  # noqa: E402
from gnsr.eval.replay import (  # noqa: E402
    DEFAULT_BUDGETS,
    GranularConfig,
    GranularKGConfig,
    MajorityConfig,
    SemanticConfig,
    SLMReasonerConfig,
    load_sessions,
    run_harness,
    subsample_sessions,
)
from gnsr.granular.behavior_table import to_decision_row  # noqa: E402
from gnsr.reasoning.granular_engine import KnowledgeGraphView  # noqa: E402
from gnsr.reasoning.reasoner import CachedReasoner, LlamaServerReasoner  # noqa: E402

DATASET = PROCESSED_DIR / "behavior_dataset.csv"
SESSIONS = PROCESSED_DIR / "replay_sessions.json"
ABLATION = PROCESSED_DIR / "ablation.json"
REPORT = REPORTS_DIR / "task_4_3_report.md"

OLLAMA_URL = "http://localhost:11434"      # LlamaServerReasoner appends /v1/chat/completions
BONSAI_URL = "http://127.0.0.1:8080"
ONLINE_MODEL = "llama3.2:latest"

FAST_ARMS = ("A", "S", "D", "RFKG")
ONLINE_ARM = "FULL_ONLINE"
OFFLINE_ARM = "FULL_OFFLINE"
# arms re-run on the offline subsample so the 27B is compared like-for-like
SUBSAMPLE_ARMS = ("A", "D", "RFKG")


# ---------------------------------------------------------------------------
# reasoners
# ---------------------------------------------------------------------------
def online_reasoner() -> CachedReasoner:
    r = LlamaServerReasoner(
        base_url=OLLAMA_URL,
        max_tokens=512,
        temperature=0.0,
        reasoning_effort=None,          # Ollama's compat layer does not take this
        extra_body={"model": ONLINE_MODEL},
    )
    r.name = ONLINE_MODEL
    return CachedReasoner(r, PROCESSED_DIR / "slm_cache_llama32_3b.json")


def offline_reasoner() -> CachedReasoner:
    r = LlamaServerReasoner(
        base_url=BONSAI_URL,
        max_tokens=16384,               # the model's ceiling, see reasoner.py
        temperature=0.0,
        reasoning_effort=None,
        extra_body={"chat_template_kwargs": {"enable_thinking": False}},
    )
    r.name = "bonsai-27b"
    return CachedReasoner(r, PROCESSED_DIR / "slm_cache_bonsai27b.json")


def build_arm(key: str, kg, online=None, offline=None):
    if key == "A":
        return MajorityConfig()
    if key == "S":
        return SemanticConfig(top_k=5)
    if key == "D":
        return GranularConfig(kg=kg)
    if key == "RFKG":
        return GranularKGConfig(kg=kg)
    if key == ONLINE_ARM:
        return SLMReasonerConfig(online, kg=kg, max_candidates=8,
                                 name=f"FULL-online: granular+KG+{ONLINE_MODEL}")
    if key == OFFLINE_ARM:
        return SLMReasonerConfig(offline, kg=kg, max_candidates=8,
                                 name="FULL-offline: granular+KG+bonsai-27b")
    raise ValueError(f"unknown arm {key!r}")


# ---------------------------------------------------------------------------
# data
# ---------------------------------------------------------------------------
def load_data():
    with DATASET.open(encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    train = [to_decision_row(r) for r in rows if r.get("split") == "train"]
    train_techs = {r["technique_id"] for r in train}
    sessions = load_sessions(SESSIONS)
    return train, train_techs, sessions


def load_ablation() -> dict:
    if ABLATION.exists():
        return json.loads(ABLATION.read_text(encoding="utf-8"))
    return {"full_corpus": {}, "offline_subsample": {}}


def save_ablation(payload: dict) -> None:
    ABLATION.parent.mkdir(parents=True, exist_ok=True)
    ABLATION.write_text(json.dumps(payload, indent=1, sort_keys=True) + "\n", encoding="utf-8")


# ---------------------------------------------------------------------------
# run
# ---------------------------------------------------------------------------
def run_arms(keys: list[str], offline_sessions: int) -> None:
    train, train_techs, sessions = load_data()
    kg = KnowledgeGraphView.load(PROCESSED_DIR)
    payload = load_ablation()

    online = offline = None
    if ONLINE_ARM in keys:
        online = online_reasoner()
        if not online.is_available():
            raise SystemExit(f"{ONLINE_ARM}: nothing listening at {OLLAMA_URL}")
    if OFFLINE_ARM in keys:
        offline = offline_reasoner()
        if not offline.is_available():
            raise SystemExit(f"{OFFLINE_ARM}: nothing listening at {BONSAI_URL}")

    # --- full corpus, both label-space conditions ---------------------------
    for key in keys:
        if key == OFFLINE_ARM:
            continue
        cfg = build_arm(key, kg, online=online)
        for cond, space in (("open", None), ("closed", train_techs)):
            res = run_harness(sessions, cfg, train, label_space=space)
            payload["full_corpus"].setdefault(key, {})[cond] = res
            print(f"[4.3] {key:<13} {cond:<6} top1={res['top1']:.4f} "
                  f"contain@5={res['containment_at'][5]:.4f} "
                  f"lat={res['mean_latency_ms']:.0f}ms")
        save_ablation(payload)

    # --- offline subsample --------------------------------------------------
    if OFFLINE_ARM in keys:
        sub = subsample_sessions(sessions, offline_sessions)
        n_obs = sum(len(s) for s in sub)
        print(f"[4.3] offline subsample: {len(sub)} sessions / {n_obs} observations")
        payload.setdefault("offline_protocol", {}).update(
            {"sessions": len(sub), "observations": n_obs,
             "session_ids": [s.session_id for s in sub],
             "max_candidates": 8}
        )
        for key in (*SUBSAMPLE_ARMS, OFFLINE_ARM):
            cfg = build_arm(key, kg, offline=offline)
            for cond, space in (("open", None), ("closed", train_techs)):
                res = run_harness(sub, cfg, train, label_space=space)
                payload["offline_subsample"].setdefault(key, {})[cond] = res
                print(f"[4.3] sub {key:<13} {cond:<6} top1={res['top1']:.4f} "
                      f"contain@5={res['containment_at'][5]:.4f} "
                      f"lat={res['mean_latency_ms']:.0f}ms")
            save_ablation(payload)
        if offline is not None:
            payload["offline_protocol"]["reasoner_stats"] = offline.stats
            save_ablation(payload)

    if online is not None:
        payload.setdefault("online_protocol", {})["reasoner_stats"] = online.stats
        save_ablation(payload)
    print(f"[4.3] wrote {ABLATION.name}")


# ---------------------------------------------------------------------------
# report
# ---------------------------------------------------------------------------
def _row(res: dict) -> str:
    # keys arrive as strings when read back from JSON, as ints when fresh in memory
    at = {int(k): v for k, v in res["containment_at"].items()}
    cells = " | ".join(f"{at[k]:.3f}" for k in DEFAULT_BUDGETS)
    lat = res["mean_latency_with_embed_ms"]
    return (f"| {res['config']} | {res['top1']:.3f} | {res['top3']:.3f} | {cells} | "
            f"{res['containment']:.3f} | {res['mean_candidate_size']:.1f} | "
            f"{lat:.0f} | {res['f1']:.3f} | {res['ttp_per_session']:.2f} |")


_HEADER = ("| arm | top-1 | top-3 | " + " | ".join(f"@{k}" for k in DEFAULT_BUDGETS)
           + " | native | cands | latency ms | macro F1 | TTPs/sess |\n"
           + "|---|---|---|---|---|---|---|---|---|---|---|")


def write_report() -> None:
    payload = load_ablation()
    full = payload.get("full_corpus", {})
    sub = payload.get("offline_subsample", {})
    on = payload.get("online_protocol", {})
    off = payload.get("offline_protocol", {})

    order = ["A", "S", "D", "RFKG", ONLINE_ARM]
    lines: list[str] = []
    lines.append("# Task 4.3 — Ablation (A / S / D / RF+KG / FULL)\n")
    lines.append("Every arm is scored over **identical scripted sessions** at **matched "
                 "candidate budgets** `K in {1,3,5,10,20,50}` and under **both** an open and "
                 "a closed label space. Native-set containment is reported but is not the "
                 "cross-arm headline (see Task 4.0).\n")

    lines.append("## Full corpus — open vocabulary\n")
    lines.append(_HEADER)
    for k in order:
        if k in full and "open" in full[k]:
            lines.append(_row(full[k]["open"]))
    lines.append("")

    lines.append("## Full corpus — closed vocabulary (the 344 train techniques)\n")
    lines.append(_HEADER)
    for k in order:
        if k in full and "closed" in full[k]:
            lines.append(_row(full[k]["closed"]))
    lines.append("")

    lines.append("## Offline SLM arm — matched subsample\n")
    if off:
        lines.append(f"Protocol: **{off.get('sessions')} sessions / {off.get('observations')} "
                     f"observations**, deterministic stride sample, {off.get('max_candidates')} "
                     f"candidates per call, thinking disabled. The other arms are re-run on the "
                     f"same subsample so the comparison is like-for-like.\n")
    lines.append(_HEADER)
    for k in ("A", "D", "RFKG", OFFLINE_ARM):
        if k in sub and "closed" in sub[k]:
            lines.append(_row(sub[k]["closed"]))
    lines.append("")

    lines.append("## SLM protocol (as run, not as intended)\n")
    lines.append(f"- **online**: `{ONLINE_MODEL}` via Ollama's OpenAI-compatible endpoint "
                 f"(`{OLLAMA_URL}`), `temperature=0`, `max_tokens=512`, full replay. "
                 f"stats: `{on.get('reasoner_stats')}`")
    lines.append(f"- **offline**: Ternary-Bonsai-2-27B-PTQ1_0 via llama-server "
                 f"(`{BONSAI_URL}`), `max_tokens=16384` (model ceiling), thinking disabled, "
                 f"deterministic subsample. stats: `{off.get('reasoner_stats')}`")
    lines.append("- Every reply is memoised to `data/processed/slm_cache_*.json`; the caches "
                 "are committed so the model's answers are reproducible evidence.\n")

    lines.append(_findings(full, sub))

    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[4.3] wrote {REPORT}")


def _findings(full: dict, sub: dict) -> str:
    """A data-derived summary. Computed from the artifact, never hand-written."""
    out = ["## What this shows\n"]
    for cond in ("open", "closed"):
        rows = [(k, v[cond]) for k, v in full.items() if cond in v]
        if not rows:
            continue
        best = max(rows, key=lambda kv: kv[1]["top1"])
        out.append(f"- **{cond} vocabulary** — best top-1: `{best[1]['config']}` "
                   f"at {best[1]['top1']:.1%}")
        d = full.get("D", {}).get(cond)
        f_arm = full.get(ONLINE_ARM, {}).get(cond)
        if d and f_arm:
            delta = f_arm["top1"] - d["top1"]
            verdict = "improves on" if delta > 0 else ("matches" if delta == 0 else "does NOT improve on")
            out.append(f"  - the online SLM arm {verdict} the granular arm "
                       f"({f_arm['top1']:.1%} vs {d['top1']:.1%}, {delta:+.1%})")
        g = full.get("RFKG", {}).get(cond)
        if d and g:
            out.append(f"  - the symbolic re-rank moves top-1 by "
                       f"{g['top1'] - d['top1']:+.1%} vs the KG-free granular arm")
    if sub:
        s_d = sub.get("D", {}).get("closed")
        s_f = sub.get(OFFLINE_ARM, {}).get("closed")
        if s_d and s_f:
            out.append(f"- **offline (27B) on the subsample** — "
                       f"{s_f['top1']:.1%} vs granular {s_d['top1']:.1%} "
                       f"({s_f['top1'] - s_d['top1']:+.1%})")
    out.append("")
    return "\n".join(out)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--arms", default=",".join(FAST_ARMS))
    ap.add_argument("--offline-sessions", type=int, default=24)
    ap.add_argument("--report", action="store_true")
    args = ap.parse_args()

    if args.report:
        write_report()
        return 0
    keys = [k.strip() for k in args.arms.split(",") if k.strip()]
    run_arms(keys, args.offline_sessions)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
