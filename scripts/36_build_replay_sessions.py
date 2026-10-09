"""Phase 4 / Task 4.1 — build the replay sessions and validate the harness.

Builds scripted attacker sessions from the frozen TEST split (one session per technique,
deterministic order), saves them as a committed artifact, and runs a SMOKE pass of the
harness over two configs to prove the plumbing works end to end.

The full ablation (all arms, including the semantic and SLM configs) is Task 4.3.

Usage:  python scripts/36_build_replay_sessions.py
"""

from __future__ import annotations

import csv
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR, REPORTS_DIR  # noqa: E402
from gnsr.eval.replay import (  # noqa: E402
    GranularConfig,
    MajorityConfig,
    build_sessions,
    run_harness,
    save_sessions,
)
from gnsr.granular.behavior_table import to_decision_row  # noqa: E402
from gnsr.reasoning.granular_engine import KnowledgeGraphView  # noqa: E402

DATASET = PROCESSED_DIR / "behavior_dataset.csv"
SESSIONS = PROCESSED_DIR / "replay_sessions.json"
REPORT = REPORTS_DIR / "task_4_1_report.md"

MAX_OBS_PER_SESSION = 8          # keeps a session to a realistic burst of commands


def _rows(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def main() -> int:
    dataset = _rows(DATASET)
    train_rows = [to_decision_row(r) for r in dataset if r.get("split") == "train"]
    test_rows = [to_decision_row(r) for r in dataset if r.get("split") == "test"]
    for row, raw in zip(test_rows, [r for r in dataset if r.get("split") == "test"]):
        row["command"] = raw["command"]

    sessions = build_sessions(test_rows, limit_per_technique=MAX_OBS_PER_SESSION)
    save_sessions(sessions, SESSIONS)

    n_obs = sum(len(s) for s in sessions)
    print(f"[4.1] sessions   : {len(sessions)} (one per technique)")
    print(f"[4.1] observations: {n_obs}")
    print(f"[4.1] wrote      : {SESSIONS.name}")

    kg = KnowledgeGraphView.load(PROCESSED_DIR)
    configs = [MajorityConfig(), GranularConfig(kg=kg)]

    results = []
    for cfg in configs:
        print(f"[4.1] running {cfg.name} ...")
        res = run_harness(sessions, cfg, train_rows)
        results.append(res)
        print(f"        top1={res['top1']:.1%} top3={res['top3']:.1%} "
              f"containment={res['containment']:.1%} "
              f"latency={res['mean_latency_ms']:.2f}ms")

    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(_render(sessions, n_obs, results), encoding="utf-8")
    print(f"[4.1] wrote: {REPORT}")
    return 0


def _render(sessions, n_obs, results) -> str:
    rows = "\n".join(
        f"| {r['config']} | {r['top1']:.1%} | {r['top3']:.1%} | {r['containment']:.1%} | "
        f"{r['f1']:.3f} | {r['mean_candidate_size']:.1f} | {r['mean_latency_ms']:.2f} | "
        f"{r['ttp_per_session']:.1f} |"
        for r in results
    )
    sizes = sorted((len(s) for s in sessions), reverse=True)
    return f"""# Task 4.1 — Deterministic Replay Harness

Generated: {datetime.now(timezone.utc).isoformat()}
Sessions: **{len(sessions)}** (one per technique) · observations: **{n_obs}** ·
max {MAX_OBS_PER_SESSION} commands per session

## What this is

A scripted attacker is a `ReplaySession`: an ordered list of observations that all carry
the same ground-truth technique — an attacker pursuing one objective. A `SystemConfig`
maps an observation to a prediction. The harness runs any config over the same sessions
and reports the same metrics, which is exactly what an ablation needs.

**Determinism is the point.** If the attacker were random, every run would differ and any
gap between ablation arms could be noise. Fixing the input means a difference between two
configs is attributable to the config.

## What this is NOT — and the plan to fix it

Replay is an **open loop**: the honeypot's response never changes what the attacker does
next. So dwell time and engagement can only be measured as *intent*, never as effect, and
the word **adaptive** is not actually tested by this harness alone.

**Task 4.2** adds a closed-loop driver: a deterministic attacker policy that reacts to the
honeypot's response. Still reproducible, but now the response has consequences — which is
the only way to test the adaptivity claim.

## Smoke pass (harness validation)

Two arms only, to prove the plumbing. The full ablation is Task 4.3.

| config | top-1 | top-3 | true TTP in candidate set | macro F1 | mean candidate set | latency (ms) | TTPs/session |
|---|---|---|---|---|---|---|---|
{rows}

## Session shape

| metric | value |
|---|---|
| sessions | {len(sessions)} |
| observations | {n_obs} |
| largest session | {sizes[0] if sizes else 0} commands |
| smallest session | {sizes[-1] if sizes else 0} commands |

## Notes

- The static arm is deliberately stupid — always answer the most frequent training
  technique. It is the floor the project has to clear, and reporting it keeps the
  headline numbers honest.
- Latency is measured per prediction inside the harness, so it includes the granular
  lookup and (for the semantic arm in Task 4.3) the embedding call. It is not a
  theoretical figure.
- `TTPs/session` counts distinct techniques a config names in one session; for the static
  arm it is 1 by construction.
"""


if __name__ == "__main__":
    raise SystemExit(main())
