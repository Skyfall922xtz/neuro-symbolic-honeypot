"""Task 4.3 (scope) — the FOUR configs the project scope names, compared like-for-like.

WHY THIS SCRIPT EXISTS
----------------------
The scope's Task 4.3 names exactly four configs to compare:

    1. SLM-only
    2. SLM + Knowledge Graph
    3. Rough/Fuzzy + Knowledge Graph
    4. Full Granular Neuro-Symbolic system

The committed ablation (`scripts/40_run_ablation.py` -> `data/processed/ablation.json`)
covers (3) and (4) honestly, but it substitutes a SEMANTIC retrieval arm for the scope's
SLM-only configs — because this project measured the SLM to be a re-ranker, not a
classifier, and the semantic arm turned out to be the stronger single signal. That
substitution is defensible and is recorded, but it is not what the scope asked for.

This script closes the literal gap. It runs all FOUR named configs, and it uses the SAME
small chat model in every SLM role (SLM-only, SLM+KG, Full). Using one model in all three
SLM roles is the point: a table that mixed models would be measuring the models, not the
architecture.

The comparison is like-for-like with the committed ablation in every other respect: the
same frozen replay sessions, the same matched candidate budgets `K in {1,3,5,10,20,50}`,
the same open/closed label-space conditions, and the same central `restrict()` filter.

Usage:
    python scripts/88_run_scope_configs.py                 # run all six rows
    python scripts/88_run_scope_configs.py --report        # rewrite the report only
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR, REPORTS_DIR          # noqa: E402
from gnsr.eval.replay import (                                    # noqa: E402
    DEFAULT_BUDGETS,
    GranularConfig,
    GranularKGConfig,
    SLMKGConfig,
    SLMOnlyConfig,
    SLMReasonerConfig,
    SemanticConfig,
    load_sessions,
    run_harness,
)
from gnsr.granular.behavior_table import to_decision_row          # noqa: E402
from gnsr.reasoning.granular_engine import KnowledgeGraphView     # noqa: E402
from gnsr.reasoning.reasoner import CachedReasoner, LlamaServerReasoner  # noqa: E402

DATASET = PROCESSED_DIR / "behavior_dataset.csv"
SESSIONS = PROCESSED_DIR / "replay_sessions.json"
OUT = PROCESSED_DIR / "scope_configs.json"
REPORT = REPORTS_DIR / "task_4_3_scope_configs.md"

# 127.0.0.1, not localhost: on Windows `localhost` resolves to ::1 first and Ollama binds
# IPv4, which cost a measured 30x on the live path (Task 4.6). Same trap, same fix.
OLLAMA_URL = "http://127.0.0.1:11434"
SLM_MODEL = "richardyoung/qwen2.5-3b-instruct-abliterated:latest"

# The four scope configs, in the scope's own order, then two reference rows.
SCOPE_ROWS = ("SLM_ONLY", "SLM_KG", "RFKG", "FULL")
REFERENCE_ROWS = ("D", "S")
ALL_ROWS = SCOPE_ROWS + REFERENCE_ROWS

ROW_LABELS = {
    "SLM_ONLY": "1. SLM-only",
    "SLM_KG": "2. SLM + KG",
    "RFKG": "3. Rough/Fuzzy + KG",
    "FULL": "4. Full granular neuro-symbolic",
    "D": "ref: Rough/Fuzzy granular (no KG)",
    "S": "ref: semantic retrieval",
}


def slm_reasoner(cache: str) -> CachedReasoner:
    """One cached client for the small chat model, shared by every SLM role."""
    r = LlamaServerReasoner(
        base_url=OLLAMA_URL,
        max_tokens=512,
        temperature=0.0,
        reasoning_effort=None,          # Ollama's compat layer does not take this field
        extra_body={"model": SLM_MODEL},
    )
    r.name = SLM_MODEL
    return CachedReasoner(r, PROCESSED_DIR / cache)


def build_row(key: str, *, reasoner: CachedReasoner, kg, vocabulary: set[str]):
    if key == "SLM_ONLY":
        return SLMOnlyConfig(reasoner, vocabulary=vocabulary, limit=8,
                             name=ROW_LABELS[key])
    if key == "SLM_KG":
        return SLMKGConfig(reasoner, kg=kg, vocabulary=vocabulary, limit=8,
                           name=ROW_LABELS[key])
    if key == "RFKG":
        return GranularKGConfig(kg=kg)
    if key == "FULL":
        return SLMReasonerConfig(reasoner, kg=kg, max_candidates=8,
                                 name=ROW_LABELS[key])
    if key == "D":
        return GranularConfig(kg=kg)
    if key == "S":
        return SemanticConfig(top_k=5)
    raise ValueError(f"unknown row {key!r}")


def load_data():
    with DATASET.open(encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    train = [to_decision_row(r) for r in rows if r.get("split") == "train"]
    train_techs = {r["technique_id"] for r in train}
    sessions = load_sessions(SESSIONS)
    return train, train_techs, sessions


def run(keys: list[str]) -> None:
    train, train_techs, sessions = load_data()
    kg = KnowledgeGraphView.load(PROCESSED_DIR)
    # The vocabulary an SLM-only arm is allowed to name: every ACTIVE technique, so a
    # hallucinated id is dropped but the arm is not artificially confined to the train
    # split (the harness's closed condition does that, centrally, for every arm).
    vocabulary = set(kg.technique_tactics)

    reasoner = slm_reasoner("slm_cache_scope_slm.json")
    if any(k in keys for k in ("SLM_ONLY", "SLM_KG", "FULL")) and not reasoner.is_available():
        raise SystemExit(f"nothing listening at {OLLAMA_URL} for {SLM_MODEL}")

    payload: dict = {"model": SLM_MODEL, "vocabulary": len(vocabulary), "rows": {}}
    if OUT.exists():
        try:
            payload = json.loads(OUT.read_text(encoding="utf-8"))
        except ValueError:
            pass
    payload.setdefault("rows", {})
    payload["model"] = SLM_MODEL
    payload["vocabulary"] = len(vocabulary)

    # ---- latency, measured the honest way ----------------------------------
    # The sweep fills its cache with a CONCURRENT prefetch for throughput, and a
    # throughput figure (~1.1 s/call at 8 workers) would flatter the single-command cost
    # a real deployment pays. So the sequential cost is measured directly, on its own
    # uncached client, before any prefetch happens.
    probe = LlamaServerReasoner(base_url=OLLAMA_URL, max_tokens=512, temperature=0.0,
                                reasoning_effort=None, extra_body={"model": SLM_MODEL})
    payload["sequential_call_ms"] = _probe_open(probe, sessions, vocabulary)
    payload["sequential_rerank_ms"] = _probe_rerank(probe, sessions, kg, train)
    print(f"[4.3-scope] sequential latency: open "
          f"{payload['sequential_call_ms']:.0f} ms, re-rank "
          f"{payload['sequential_rerank_ms']:.0f} ms", flush=True)

    for key in keys:
        cfg = build_row(key, reasoner=reasoner, kg=kg, vocabulary=vocabulary)
        for cond, space in (("open", None), ("closed", train_techs)):
            res = run_harness(sessions, cfg, train, label_space=space)
            payload["rows"].setdefault(key, {})[cond] = res
            print(f"[4.3-scope] {key:<9} {cond:<6} top1={res['top1']:.4f} "
                  f"top3={res['top3']:.4f} contain@5={res['containment_at'][5]:.4f} "
                  f"cands={res['mean_candidate_size']:.1f} "
                  f"prefetch={res.get('prefetch_s', 0.0):.0f}s", flush=True)
            OUT.write_text(json.dumps(payload, indent=1, sort_keys=True) + "\n",
                           encoding="utf-8")
    payload["reasoner_stats"] = getattr(reasoner, "stats", None)
    OUT.write_text(json.dumps(payload, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    print(f"[4.3-scope] wrote {OUT.name}")


def _distinct_commands(sessions, n: int) -> list[str]:
    return sorted({o.command for s in sessions for o in s.observations if o.command})[:n]


def _probe_open(probe, sessions, vocabulary, n: int = 10) -> float:
    """Mean wall time of ONE open-recall call with nothing else in flight."""
    cmds = _distinct_commands(sessions, n)
    t0 = time.perf_counter()
    for c in cmds:
        probe.propose_open(c, vocabulary, 8)
    return (time.perf_counter() - t0) / max(len(cmds), 1) * 1000


def _probe_rerank(probe, sessions, kg, train, n: int = 8) -> float:
    """Mean wall time of ONE re-rank call, on the real granular candidate sets."""
    from gnsr.eval.replay import SLMReasonerConfig

    cfg = SLMReasonerConfig(probe, kg=kg, max_candidates=8)
    cfg.prepare(train)
    pairs = []
    for s in sessions:
        for o in s.observations:
            cands, ctx, _v = cfg._question(o)
            if cands:
                pairs.append((o.command, cands, ctx))
            if len(pairs) >= n:
                break
        if len(pairs) >= n:
            break
    if not pairs:
        return 0.0
    t0 = time.perf_counter()
    for command, cands, ctx in pairs:
        probe.propose(command, cands, ctx)
    return (time.perf_counter() - t0) / len(pairs) * 1000


# ---------------------------------------------------------------------------
# report
# ---------------------------------------------------------------------------
def _row(key: str, res: dict, latency_ms: float) -> str:
    at = {int(k): v for k, v in res["containment_at"].items()}
    cells = " | ".join(f"{at[k]:.3f}" for k in DEFAULT_BUDGETS)
    return (f"| {ROW_LABELS[key]} | {res['top1']:.3f} | {res['top3']:.3f} | {cells} | "
            f"{res['containment']:.3f} | {res['mean_candidate_size']:.1f} | "
            f"{latency_ms:.0f} | {res['f1']:.3f} | {res['ttp_per_session']:.2f} |")


_HEADER = ("| config | top-1 | top-3 | " + " | ".join(f"@{k}" for k in DEFAULT_BUDGETS)
           + " | native | cands | latency ms | macro F1 | TTPs/sess |\n"
           + "|---|---|---|---|---|---|---|---|---|---|---|")


def _latency_for(key: str, res: dict, payload: dict) -> float:
    """The latency a SINGLE command sees, not the concurrent sweep's throughput.

    The three SLM rows replay from a cache filled by a concurrent prefetch, so the
    harness's own `mean_latency_ms` is a cache-hit time and would understate the cost.
    For those rows the measured SEQUENTIAL per-call latency is reported instead. The
    deterministic rows never touch the model, so their harness latency is the real one.
    """
    if key == "SLM_ONLY" or key == "SLM_KG":
        return float(payload.get("sequential_call_ms") or res["mean_latency_with_embed_ms"])
    if key == "FULL":
        return float(payload.get("sequential_rerank_ms") or res["mean_latency_with_embed_ms"])
    return res["mean_latency_with_embed_ms"]


def write_report() -> None:
    payload = json.loads(OUT.read_text(encoding="utf-8"))
    rows = payload.get("rows", {})
    lines: list[str] = []
    lines.append("# Task 4.3 (scope) — the four named configs, like-for-like\n")
    lines.append(
        "The scope's Task 4.3 names four configs — **SLM-only**, **SLM + KG**, "
        "**Rough/Fuzzy + KG**, **Full granular neuro-symbolic** — and this is that "
        "comparison. One small chat model "
        f"(`{payload.get('model')}`) fills every SLM role, so the only thing that varies "
        "between rows 1, 2 and 4 is the architecture. Every row is scored over the "
        "**identical frozen replay** (253 sessions / 398 observations) at **matched "
        "candidate budgets** `K in {1,3,5,10,20,50}` and under **both** label-space "
        "conditions. Two reference rows are added below the four, because a comparison "
        "that hid the strongest baseline would be flattering and incomplete.\n")
    lines.append("## Open vocabulary\n")
    lines.append(_HEADER)
    for k in ALL_ROWS:
        if k in rows and "open" in rows[k]:
            lines.append(_row(k, rows[k]["open"], _latency_for(k, rows[k]["open"], payload)))
    lines.append("")
    lines.append("## Closed vocabulary (the 344 train techniques)\n")
    lines.append(_HEADER)
    for k in ALL_ROWS:
        if k in rows and "closed" in rows[k]:
            lines.append(_row(k, rows[k]["closed"], _latency_for(k, rows[k]["closed"], payload)))
    lines.append("")
    lines.append(_findings(rows))
    lines.append("## Protocol\n")
    lines.append(f"- model: `{payload.get('model')}` via Ollama `{OLLAMA_URL}`, "
                 "`temperature=0`, `max_tokens=512`; every reply memoised to "
                 "`data/processed/slm_cache_scope_*.json` as committed evidence")
    lines.append(f"- SLM-only / SLM+KG vocabulary: the **{payload.get('vocabulary')}** "
                 "active ATT&CK techniques (a hallucinated id is dropped, not counted)")
    lines.append("- **the latency column for the three SLM rows is the measured SEQUENTIAL "
                 f"per-command cost** ({payload.get('sequential_call_ms', 0):.0f} ms for "
                 f"open recall, {payload.get('sequential_rerank_ms', 0):.0f} ms for "
                 "re-rank) — what one command costs when it is the only call in flight. "
                 "The sweep itself fills its cache with a concurrent prefetch for "
                 "throughput, and reporting that throughput (~1.1 s/call at 8 workers) as "
                 "the latency would flatter the config. The two deterministic rows never "
                 "call a model, so their harness latency is the real one.")
    lines.append("- `containment@K` for the two SLM-only rows is **capped by the model's "
                 "own output length** (<=8 ids); that cap is a property of the config, "
                 "not a scoring artefact, and is reported rather than normalised away.\n")
    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[4.3-scope] wrote {REPORT}")


def _findings(rows: dict) -> str:
    out = ["## What this shows\n"]
    for cond in ("open", "closed"):
        have = [(k, rows[k][cond]) for k in ALL_ROWS if k in rows and cond in rows[k]]
        if not have:
            continue
        best = max(have, key=lambda kv: kv[1]["top1"])
        out.append(f"- **{cond}** — best top-1: `{ROW_LABELS[best[0]]}` at "
                   f"{best[1]['top1']:.1%}")
        # The two structural questions the four configs exist to answer.
        if "SLM_ONLY" in rows and "SLM_KG" in rows:
            a = rows["SLM_ONLY"][cond]["top1"]
            b = rows["SLM_KG"][cond]["top1"]
            out.append(f"  - the **knowledge graph** moves SLM-only {a:.1%} -> "
                       f"{b:.1%} ({b - a:+.1%})")
        if "FULL" in rows and "SLM_KG" in rows:
            a = rows["SLM_KG"][cond]["top1"]
            b = rows["FULL"][cond]["top1"]
            out.append(f"  - adding the **granular candidate layer** to SLM+KG moves "
                       f"{a:.1%} -> {b:.1%} ({b - a:+.1%})")
        if "FULL" in rows and "RFKG" in rows:
            a = rows["RFKG"][cond]["top1"]
            b = rows["FULL"][cond]["top1"]
            out.append(f"  - the **SLM re-rank** on top of Rough/Fuzzy + KG moves "
                       f"{a:.1%} -> {b:.1%} ({b - a:+.1%})")
    out.append("")
    return "\n".join(out)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rows", default=",".join(ALL_ROWS))
    ap.add_argument("--report", action="store_true")
    args = ap.parse_args()
    if args.report:
        write_report()
        return 0
    keys = [k.strip() for k in args.rows.split(",") if k.strip()]
    run(keys)
    write_report()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
