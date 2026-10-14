"""Task 5.4 — the joint P2/P3 experiment: an LLM adversary that READS.

The question this answers
-------------------------
Canned vs rendered was settled at Tasks 5.1/5.3 with a decision-preserving null: the
renderer sits BEHIND the inference layer, so it changes no deception dynamic — max
|delta| = 0.0 across 11 metrics over 253 sessions, and still 0.0 with a
reply-reading adversary watching. That result is real but has a limitation recorded
with it: **the harness's adversary cannot notice a render, so the harness cannot
measure what a render is worth.**

This closes it. A model-driven adversary (agents/llm_reader.py) runs as a separate
process over the same JSON pipe Task 4.14 built and Task 5.3 proved works. It reads
the reply, reasons about it, and reports a `belief` — its own estimate that it is
inside a honeypot. That belief is a metric this harness has never had.

The arms
--------
    llm_canned      LLM adversary + canned surface (72.4% advertised-binary coverage)
    llm_rendered    LLM adversary + copy-rendered surface (decision-preserving)
    llm_generative  LLM adversary + generative mode ON (98.0% coverage)

`llm_rendered` vs `llm_canned` re-tests the null under an adversary that can read:
copy mode preserves reply CONTENT, so it should stay 0. `llm_generative` is the new
comparison — it changes what the host WILL answer, not how it phrases it.

The honest framing
------------------
Whether a dwell lift appears is not assumed. Generative mode was defaulted ON for a
measured reason (55% of advertised binaries answering nothing is a fingerprint); this
asks whether an adversary reacts to that. If it does not, that is the result.
"""

from __future__ import annotations

import argparse
import json
import math
import statistics
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT / "src", ROOT):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from gnsr.eval.attacker import AttackerError, StdioAttacker       # noqa: E402
from gnsr.eval.closed_loop import run_session                     # noqa: E402
from gnsr.eval.replay import load_sessions                        # noqa: E402
from gnsr.honeypot.live_session import LiveSessionEngine           # noqa: E402
from gnsr.honeypot.renderer import Renderer, FilterRouter          # noqa: E402

AGENT = ROOT / "agents" / "llm_reader.py"
PROCESSED = ROOT / "data" / "processed"
OUT = PROCESSED / "llm_adversary_ablation.json"
JUDGE_CALIBRATION = PROCESSED / "fidelity_judge_calibration.json"

ARMS = (
    ("llm_canned",     dict(generative=False)),
    ("llm_rendered",   dict(generative=False)),
    ("llm_generative", dict(generative=True)),
)
SESSIONS_PER_ARM = 40      # each turn is a model call, so this is the cost knob

# Task 5.5. The judge the run is ABOUT to use, with its measured competence attached.
# The fidelity channel reports a rate; a rate is only interpretable against the
# instrument's sensitivity, because a rate produced by a blind judge reads as a null.
# `scripts/82` measures it; this reads the measurement and stamps it onto the artifact
# so the number and its instrument travel together and cannot be quoted apart.
SENSITIVITY_FLOOR = 0.80
SPECIFICITY_FLOOR = 0.80


def judge_provenance() -> dict:
    """Look up the active judge's measured skill. Never fatal — absence is recorded."""
    from agents.llm_reader import JUDGE_MODEL

    if not JUDGE_CALIBRATION.exists():
        return {"model": JUDGE_MODEL, "calibrated": False,
                "note": "no calibration artifact — run scripts/82_fidelity_judge_"
                        "calibration.py; the fidelity channel is UNVALIDATED"}
    try:
        cal = json.loads(JUDGE_CALIBRATION.read_text(encoding="utf-8"))
    except (ValueError, OSError) as exc:
        return {"model": JUDGE_MODEL, "calibrated": False,
                "note": f"calibration unreadable: {exc}"}

    entry = next((j for j in cal.get("judges", [])
                  if j.get("model") == JUDGE_MODEL and "balanced_accuracy" in j), None)
    if entry is None:
        return {"model": JUDGE_MODEL, "calibrated": False,
                "note": "this judge was not among the calibrated candidates; its "
                        "sensitivity is unknown and the fidelity rate below is "
                        "UNVALIDATED"}
    ok = (entry["sensitivity"] >= SENSITIVITY_FLOOR
          and entry["specificity"] >= SPECIFICITY_FLOOR)
    out = {
        "model": JUDGE_MODEL,
        "calibrated": True,
        "sensitivity": entry["sensitivity"],
        "specificity": entry["specificity"],
        "balanced_accuracy": entry["balanced_accuracy"],
        "clears_floor": ok,
        "note": ("the fidelity channel is CALIBRATED" if ok else
                 "the fidelity channel is NOT calibrated for this judge (sensitivity "
                 f"{entry['sensitivity']:.2f}, specificity {entry['specificity']:.2f}) "
                 "— treat the implausible rate below as uninterpretable"),
    }
    if "sensitivity_range" in entry:
        out["sensitivity_range"] = entry["sensitivity_range"]
    return out


def _entropy_bits(counts: Counter) -> float:
    total = sum(counts.values())
    if total <= 0 or len(counts) <= 1:
        return 0.0
    return -sum((n / total) * math.log2(n / total) for n in counts.values())


def build_controller(processed_dir: Path):
    """The same controller construction scripts/77 uses, so arms are comparable."""
    import csv

    from gnsr.eval.closed_loop import GranularController
    from gnsr.granular.behavior_table import to_decision_row
    from gnsr.honeypot.response import FamilyProfiles
    from gnsr.reasoning.granular_engine import KnowledgeGraphView

    with (processed_dir / "behavior_dataset.csv").open(encoding="utf-8", newline="") as fh:
        raw = list(csv.DictReader(fh))
    train = [to_decision_row(r) for r in raw if r.get("split") == "train"]
    kg = KnowledgeGraphView.load(processed_dir)
    profiles = FamilyProfiles.build(train)
    return lambda: _prepared(GranularController(profiles, kg), train)


def _prepared(controller, train):
    controller.prepare(train)
    return controller


def summarise(arm: str, results: list, beliefs_mean: list[float],
              beliefs_max: list[float], flagged: list[float],
              fallbacks: int, judged: list[bool],
              judge_asks: int = 0, judge_none: int = 0,
              judge_none_why: Counter | None = None,
              empty_replies: int = 0) -> dict:
    n = len(results) or 1
    named = Counter(t for r in results for t in r.techniques_named)
    commands = [t.command for r in results for t in r.turns]
    return {
        "name": arm,
        "sessions": len(results),
        # The published loop metrics, so this study is comparable to 57/77.
        "mean_dwell_turns": sum(r.dwell_turns for r in results) / n,
        "completion_rate": sum(1.0 if r.completed else 0.0 for r in results) / n,
        "abandon_rate": sum(1.0 if r.abandoned else 0.0 for r in results) / n,
        "mean_final_suspicion": sum(r.final_suspicion for r in results) / n,
        "coherence_rate": sum(r.coherent_turns / r.dwell_turns if r.dwell_turns else 0.0
                              for r in results) / n,
        "mean_intelligence_yield": sum(len(r.techniques_named) for r in results) / n,
        "interaction_depth_commands_per_session": len(commands) / n,
        "ttp_entropy_bits": _entropy_bits(named),
        "distinct_ttps_named": len(named),
        "deception_persistence": sum(1.0 if r.completed and not r.abandoned else 0.0
                                     for r in results) / n,
        # The belief channel: global suspicion, from the adversary's own words.
        "mean_belief": statistics.fmean(beliefs_mean) if beliefs_mean else 0.0,
        "max_belief": max(beliefs_max) if beliefs_max else 0.0,
        "flagged_rate": statistics.fmean(flagged) if flagged else 0.0,
        "flagged_sessions": int(sum(flagged)),
        # The FIDELITY channel: the per-reply judgement. This is the metric that can
        # actually see a renderer, because it asks about one reply, not a session.
        # `judge_asks`/`judge_none` are the instrument's own accounting (Task 5.6):
        # a verdict the judge declined to give is a lost sample, not evidence about
        # the reply, and only the ask count makes the difference visible.
        "replies_judged": len(judged),
        "implausible_replies": sum(1 for p in judged if p is False),
        "implausible_rate": (sum(1 for p in judged if p is False) / len(judged)
                             if judged else 0.0),
        "judge_asks": judge_asks,
        "judge_none": judge_none,
        "judge_none_why": dict(judge_none_why or Counter()),
        "empty_replies": empty_replies,
        "model_fallback_turns": fallbacks,
        "command_histogram": dict(Counter(c.split()[0] if c.split() else ""
                                          for c in commands)),
        "sequences": [[t.command for t in r.turns] for r in results],
    }


def run_arm(arm: str, sessions: list, fresh_controller, *, generative: bool,
            agent_argv: list[str]) -> dict:
    """Every session in this arm, driven by the external LLM adversary."""
    results, beliefs_mean, beliefs_max, flagged = [], [], [], []
    judged: list[bool] = []
    fallbacks = 0
    judge_asks = judge_none = empty_replies = 0
    none_why: Counter = Counter()

    for i, session in enumerate(sessions):
        engine = LiveSessionEngine.from_artifacts(
            PROCESSED, semantic=False, session_id=f"{arm}-{i:04d}",
            renderer=Renderer(filter_router=FilterRouter(budget_ms=30000)),
            generative=generative,
        )
        agent = StdioAttacker(argv=agent_argv, timeout=180.0)
        try:
            def _render(command, action, _engine=engine):          # noqa: E731
                return _engine.process(command).response

            try:
                result = run_session(session, fresh_controller(), attacker=agent,
                                     render=_render)
            except AttackerError as exc:
                print(f"    session {i}: agent error {exc}", flush=True)
                continue
            results.append(result)

            if agent.beliefs:
                beliefs_mean.append(statistics.fmean(agent.beliefs))
                beliefs_max.append(max(agent.beliefs))
                flagged.append(1.0 if max(agent.beliefs) >= 50 else 0.0)
            else:
                flagged.append(0.0)
            judged.extend(agent.plausibility)
            fallbacks += agent.fallbacks
            judge_asks += agent.judge_asks
            judge_none += agent.judge_none
            empty_replies += agent.empty_replies
            none_why.update(agent.judge_none_why)
        finally:
            agent.close()

    out = summarise(arm, results, beliefs_mean, beliefs_max, flagged, fallbacks,
                    judged, judge_asks, judge_none, none_why, empty_replies)
    answered = judge_asks - judge_none
    if judge_asks:
        print(f"    fidelity: {answered}/{judge_asks} judge verdicts "
              f"({judge_none} unanswered: {dict(none_why) or 'no reasons'}; "
              f"{empty_replies} replies were EMPTY and judged nothing)", flush=True)
    return out


def _delta(a: dict, b: dict, keys: tuple[str, ...]) -> dict:
    return {k: round(b[k] - a[k], 4) for k in keys}


_METRIC_KEYS = ("mean_dwell_turns", "mean_intelligence_yield", "abandon_rate",
                "mean_final_suspicion", "coherence_rate", "deception_persistence",
                "mean_belief", "flagged_rate", "distinct_ttps_named")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--sessions", type=int, default=SESSIONS_PER_ARM)
    args = ap.parse_args()

    sessions = load_sessions(PROCESSED / "replay_sessions.json")
    # Same objective mix for every arm, deterministically, so the arms are
    # comparable and a re-run reproduces the same sessions.
    picked, seen = [], Counter()
    for s in sessions:
        obj = getattr(s, "technique_id", "")
        if seen[obj] < 2:
            seen[obj] += 1
            picked.append(s)
        if len(picked) >= args.sessions:
            break
    sessions = picked
    print(f"{len(sessions)} sessions per arm x {len(ARMS)} arms", flush=True)

    controller = build_controller(PROCESSED)
    argv = [sys.executable, str(AGENT)]

    results = {}
    for arm, opts in ARMS:
        print(f"[{arm}] generative={opts['generative']} ...", flush=True)
        results[arm] = run_arm(arm, sessions, controller, agent_argv=argv, **opts)
        r = results[arm]
        print(f"    dwell {r['mean_dwell_turns']:.2f}  "
              f"yield {r['mean_intelligence_yield']:.2f}  "
              f"belief {r['mean_belief']:.1f}  flagged {r['flagged_rate']:.0%}  "
              f"fallbacks {r['model_fallback_turns']}", flush=True)

    canned = results["llm_canned"]
    rendered = results["llm_rendered"]
    generated = results["llm_generative"]

    payload = {
        "sessions_per_arm": len(sessions),
        "arms": {k: {kk: vv for kk, vv in v.items() if kk != "sequences"}
                 for k, v in results.items()},
        "copy_render_null": _delta(canned, rendered, _METRIC_KEYS),
        "generative_vs_canned": _delta(canned, generated, _METRIC_KEYS),
        "belief_by_arm": {k: round(v["mean_belief"], 2) for k, v in results.items()},
        "flagged_by_arm": {k: round(v["flagged_rate"], 3) for k, v in results.items()},
        # Task 5.5. The instrument's measured skill, stamped onto its own output. A
        # fidelity rate is only interpretable against its judge's sensitivity, and this
        # is what stops the number being quoted without it.
        "fidelity_judge": judge_provenance(),
    }
    OUT.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    jp = payload["fidelity_judge"]
    print("\nfidelity judge: " + jp["model"])
    print("  " + jp.get("note", ""))
    if jp.get("calibrated"):
        print(f"  measured sensitivity {jp['sensitivity']:.2f}, "
              f"specificity {jp['specificity']:.2f}"
              + (f", range {jp['sensitivity_range'][0]:.2f}-"
                 f"{jp['sensitivity_range'][1]:.2f}" if "sensitivity_range" in jp else ""))

    print("\ncopy-render null (canned -> rendered, under an LLM adversary):")
    for k, v in payload["copy_render_null"].items():
        print(f"    {k:26s} {v:+.3f}")
    print("generative vs canned (under the same LLM adversary):")
    for k, v in payload["generative_vs_canned"].items():
        print(f"    {k:26s} {v:+.3f}")
    print(f"\nwrote {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
