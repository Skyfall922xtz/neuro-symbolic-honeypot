"""Does a REPLY-READING adversary change what the honeypot's rendering is worth?

Two questions this answers that the earlier ablation (scripts/71) could not.

The canned-vs-rendered closed loop returned delta = 0 on every metric, reported as an
architectural property: the renderer sits BEHIND the decision, so it changes no
deception dynamic. But the loop's default attacker is a script-follower that never
reads the reply, so that measurement could not distinguish two very different claims:

    (a) rendering changes nothing;          (b) nothing in the loop would notice.

This script separates them by running the same sessions against a deterministic
adversary that DOES read the reply, over the JSON pipe Task 4.14 built for Project 3's
agent (`gnsr.eval.attacker.StdioAttacker`). Three things fall out:

  1. THE WIRE, MEASURED. StdioAttacker has only ever been exercised against two-line
     stubs. Here a real adversarial process drives a full closed loop, which is the
     precondition the joint Project 2 / Project 3 experiment depends on.
  2. READER vs SCRIPT. How much of the loop's null was the attacker's blindness.
  3. RENDERED vs CANNED, UNDER A READER. Whether copy-mode rendering is semantically
     inert even for an adversary that actually consumes the text. If it is, the
     earlier null has a second, independent cause — and that is worth knowing before
     Project 3 spends its budget on a bigger adversary.

The adversary is `agents/reply_reader.py`: deterministic (no RNG, no clock, no
network), outside the package so the Task 4.14 boundary holds, and driven by the same
command representation the live engine uses.

Run:  python scripts/77_reactive_ablation.py [--offline] [--full]
"""

from __future__ import annotations

import argparse
import json
import math
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from gnsr.common.paths import PROCESSED_DIR  # noqa: E402
from gnsr.eval.attacker import StdioAttacker  # noqa: E402
from gnsr.eval.closed_loop import GranularController, run_session  # noqa: E402
from gnsr.eval.replay import load_sessions  # noqa: E402
from gnsr.honeypot.renderer import Renderer, FilterRouter  # noqa: E402

OUT = PROCESSED_DIR / "reactive_ablation.json"
AGENT = ROOT / "agents" / "reply_reader.py"

# Model calls are the only expensive step, so the rendered arms run a deterministic
# subset of the session set. The canned arms run everything, and every comparison is
# made WITHIN the same session subset so the arms are directly comparable.
_METRIC_KEYS = (
    "mean_dwell_turns", "completion_rate", "abandon_rate", "mean_final_suspicion",
    "mean_uncertainty_reduction", "coherence_rate", "mean_intelligence_yield",
    "interaction_depth_commands_per_session", "ttp_entropy_bits",
    "distinct_ttps_named", "deception_persistence",
)

SUBSET = 64


def _entropy_bits(counts: Counter) -> float:
    total = sum(counts.values())
    if not total:
        return 0.0
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def summarise(name: str, results: list) -> dict:
    n = len(results) or 1
    dwell = [r.dwell_turns for r in results]
    named = Counter(t for r in results for t in r.techniques_named)
    commands = [t.command for r in results for t in r.turns]
    return {
        "name": name,
        "sessions": len(results),
        "mean_dwell_turns": sum(dwell) / n,
        "completion_rate": sum(1.0 if r.completed else 0.0 for r in results) / n,
        "abandon_rate": sum(1.0 if r.abandoned else 0.0 for r in results) / n,
        "mean_final_suspicion": sum(r.final_suspicion for r in results) / n,
        "mean_uncertainty_reduction": sum(r.uncertainty_reduction for r in results) / n,
        "coherence_rate": sum(r.coherent_turns / r.dwell_turns if r.dwell_turns else 0.0
                              for r in results) / n,
        "mean_intelligence_yield": sum(len(r.techniques_named) for r in results) / n,
        "intelligence_yield_ttps_per_session": sum(len(r.techniques_named) for r in results) / n,
        "interaction_depth_commands_per_session": len(commands) / n,
        "ttp_entropy_bits": _entropy_bits(named),
        "distinct_ttps_named": len(named),
        "deception_persistence": sum(1.0 if r.completed and not r.abandoned else 0.0
                                     for r in results) / n,
        "command_histogram": dict(Counter(c.split()[0] if c.split() else "" for c in commands)),
        "sequences": [[t.command for t in r.turns] for r in results],
    }


def run_arm(name: str, sessions: list, controller, train_rows: list, *,
            reader: bool, renderer=None, generative: bool = False) -> dict:
    """Run one attacker x one reply-surface arm over the given sessions."""
    results = []
    counter = {"n": 0}
    for session in sessions:
        counter["n"] += 1
        engine = None
        if renderer is not None:
            from gnsr.honeypot.live_session import LiveSessionEngine
            engine = LiveSessionEngine.from_artifacts(
                PROCESSED_DIR, semantic=False,
                session_id=f"react-{counter['n']:04d}", renderer=renderer,
                generative=generative)
        agent = None
        if reader:
            agent = StdioAttacker(argv=[sys.executable, str(AGENT)])
            agent.start()
        try:
            if engine is not None:
                def _render(command, action, _engine=engine):
                    try:
                        return _engine.process(command).response
                    except Exception:                          # noqa: BLE001
                        return ""
                result = run_session(session, controller, attacker=agent, render=_render)
            else:
                result = run_session(session, controller, attacker=agent)
            results.append(result)
        finally:
            if agent is not None:
                agent.close()
    return summarise(name, results)


def _deltas(a: dict, b: dict, keys: tuple[str, ...]) -> dict:
    return {k: round(abs(a[k] - b[k]), 6) for k in keys}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--offline", action="store_true",
                    help="never call the model; rendered arms are skipped")
    ap.add_argument("--full", action="store_true",
                    help=f"run every session in the rendered arms (slow; default {SUBSET})")
    args = ap.parse_args()

    import csv

    from gnsr.granular.behavior_table import to_decision_row
    from gnsr.honeypot.response import FamilyProfiles
    from gnsr.reasoning.granular_engine import KnowledgeGraphView

    sessions = load_sessions(PROCESSED_DIR / "replay_sessions.json")
    with (PROCESSED_DIR / "behavior_dataset.csv").open(encoding="utf-8", newline="") as fh:
        raw = list(csv.DictReader(fh))
    train_rows = [to_decision_row(r) for r in raw if r.get("split") == "train"]

    kg = KnowledgeGraphView.load(PROCESSED_DIR)
    profiles = FamilyProfiles.build(train_rows)
    print(f"sessions: {len(sessions)}; train rows: {len(train_rows)}")

    def fresh_controller() -> GranularController:
        ctrl = GranularController(profiles, kg)
        ctrl.prepare(train_rows)
        return ctrl

    # Arm A — the reference: script-follower, canned replies, whole set.
    a = run_arm("scripted + canned", sessions, fresh_controller(), train_rows,
                reader=False)
    print(f"  A scripted + canned      : dwell {a['mean_dwell_turns']:.3f}, "
          f"yield {a['mean_intelligence_yield']:.3f}")

    # Arm B — the reply-reader against the same canned replies. This is the arm that
    # answers "how much of the null was the attacker's blindness".
    b = run_arm("reply-reader + canned", sessions, fresh_controller(), train_rows,
                reader=True)
    print(f"  B reply-reader + canned  : dwell {b['mean_dwell_turns']:.3f}, "
          f"yield {b['mean_intelligence_yield']:.3f}")

    subset = sessions if args.full else sessions[::max(1, len(sessions) // SUBSET)]
    print(f"  rendered-arm subset: {len(subset)} sessions")

    rendered = {}
    if args.offline:
        print("  [offline] rendered arms skipped")
    else:
        rend = Renderer(filter_router=FilterRouter(budget_ms=8000))
        if not rend.is_available():
            print("  [!] Ollama unreachable; rendered arms skipped")
        else:
            b_sub = run_arm("reply-reader + canned (subset)", subset,
                            fresh_controller(), train_rows, reader=True)
            c = run_arm("reply-reader + rendered", subset, fresh_controller(),
                        train_rows, reader=True, renderer=rend)
            d = run_arm("scripted + rendered (subset)", subset,
                        fresh_controller(), train_rows, reader=False, renderer=rend)
            print(f"  B' reply-reader + canned  : dwell {b_sub['mean_dwell_turns']:.3f}, "
                  f"yield {b_sub['mean_intelligence_yield']:.3f}")
            print(f"  C  reply-reader + rendered: dwell {c['mean_dwell_turns']:.3f}, "
                  f"yield {c['mean_intelligence_yield']:.3f}")
            print(f"  D  scripted + rendered    : dwell {d['mean_dwell_turns']:.3f}, "
                  f"yield {d['mean_intelligence_yield']:.3f}")
            rendered = {
                "subset_sessions": len(subset),
                "reader_canned_subset": b_sub,
                "reader_rendered": c,
                "scripted_rendered": d,
                # Rendering under a REPLY-READING adversary: the comparison that
                # separates "rendering changes nothing" from "nothing would notice".
                "reader_deltas": _deltas(b_sub, c, _METRIC_KEYS),
                # The adversary model under rendering, for the cross-check.
                "scripted_deltas": _deltas(b_sub, d, _METRIC_KEYS),
            }

    # Command-sequence divergence: how often the reader's transcript is one the
    # script-follower would never have produced. Computed BEFORE the sequences are
    # dropped from the payload — they are the largest field and are not evidence.
    reader_vs_scripted = _deltas(a, b, _METRIC_KEYS)
    seqs_a = {tuple(s) for s in a["sequences"]}
    seqs_b = {tuple(s) for s in b["sequences"]}
    divergent = sum(1 for s in b["sequences"] if tuple(s) not in seqs_a)
    reader_total = len(b["sequences"])

    payload = {
        "sessions_total": len(sessions),
        "arms": {"scripted_canned": a, "reader_canned": b, **rendered},
        "reader_vs_scripted_deltas": reader_vs_scripted,
        "reader_divergent_sequences": divergent,
        "reader_divergent_fraction": divergent / max(1, reader_total),
        "scripted_sequence_uniqueness": f"{len(seqs_a)} distinct",
        "reader_sequence_uniqueness": f"{len(seqs_b)} distinct",
    }
    # Sequences are large; keep them only for the arms that are cheap to store.
    # `rendered` also carries scalar metadata, so only pop from dict values.
    for arm_name, arm in list(payload["arms"].items()):
        if isinstance(arm, dict):
            arm.pop("sequences", None)
        else:
            payload["arms"][arm_name] = arm

    OUT.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"\nreader vs scripted deltas: {reader_vs_scripted}")
    print(f"reader transcripts not produced by the script-follower: "
          f"{divergent}/{reader_total} "
          f"({payload['reader_divergent_fraction']:.1%})")
    print(f"wrote {OUT.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
