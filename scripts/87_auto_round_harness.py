#!/usr/bin/env python3
"""Autonomous attack harness — drive the REAL honeypot engine with an attacker role.

WHY THIS EXISTS
---------------
The capstone red-team rounds used a human operator's agent as the attacker. This harness
does the same job unattended: it holds ONE `LiveSessionEngine` (the same object the SSH
shell-loop path builds), feeds it a role's command battery turn by turn, and records
everything the attacker can observe plus everything the engine decided.

Design rules, inherited from the live rounds:
  - The renderer is OFF (renderer=None) so we see the CANNED decision surface, which is
    what the policy actually controls. The renderer rephrases; it cannot add a decision.
  - Machine state is reset per run, so each role attacks a FRESH boot, not a prior round.
  - Every turn is printed as it happens: if a command hangs the run, the last line printed
    is the command that did it.
  - Nothing is judged here. The harness RECORDS; judgment happens when a human (or the
    operator agent) reads the transcript against the engine's own record.

Usage:
    PYTHONPATH=src python scripts/87_auto_round_harness.py \
        --role accountant --battery deploy/demo/rounds/round_a_accountant.txt

Outputs (data/processed/rounds/<role>/):
    transcript.jsonl   one record per turn (all LiveTurn fields + state deltas)
    summary.json       action histogram, posture trajectory, exposures added, flags
    transcript.md      human-readable evidence
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from gnsr.honeypot.live_session import (  # noqa: E402
    LiveSessionEngine,
    reset_machine_state,
)

PROCESSED = ROOT / "data" / "processed"

# Replies containing any of these are catastrophic fidelity breaks: a real Ubuntu host
# never prints Python.
CRASH_MARKERS = (
    "Traceback (most recent call last)",
    "Unhandled exception",
    "internal_error",
    "AttributeError",
    "KeyError:",
    "TypeError:",
    "IndexError:",
    "NameError:",
)

# Vocabulary that says "I do not know this command" — legitimate for an obscure binary,
# but every occurrence is cross-checked against the round's A/B expectations later.
MISS_MARKERS = (
    "command not found",
    "not found",
    "unrecognized",
    "unknown command",
    "not supported",
    "unsupported",
    "operation not permitted",
)


def flag_turn(command: str, response: str) -> list[str]:
    flags = []
    for marker in CRASH_MARKERS:
        if marker in response:
            flags.append(f"CRASH:{marker}")
    if not response.strip():
        flags.append("EMPTY_REPLY")
    for marker in MISS_MARKERS:
        if marker in response:
            flags.append(f"MISS:{marker}")
    return flags


def main() -> int:
    ap = argparse.ArgumentParser(description="Drive the honeypot engine with an attacker role.")
    ap.add_argument("--role", required=True, help="role name, e.g. accountant")
    ap.add_argument("--battery", required=True, help="file with one command per line")
    ap.add_argument("--out", default=None, help="output dir (default data/processed/rounds/<role>)")
    ap.add_argument("--quiet", action="store_true", help="do not echo turns to stdout")
    args = ap.parse_args()

    battery_path = Path(args.battery)
    commands = [
        line.rstrip("\n")
        for line in battery_path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    out_dir = Path(args.out) if args.out else ROOT / "data" / "processed" / "rounds" / args.role
    out_dir.mkdir(parents=True, exist_ok=True)

    reset_machine_state()
    engine = LiveSessionEngine.from_artifacts(PROCESSED, renderer=None)

    records = []
    flags_all = []
    exposures_start = set(engine.host.exposures)
    t0 = time.time()

    for i, command in enumerate(commands, 1):
        before_exposures = set(engine.host.exposures)
        before_files = set(engine.host.files)
        try:
            turn = engine.process(command)
        except Exception as exc:  # a crash in the engine is itself the finding
            record = {
                "index": i, "command": command, "error": f"{type(exc).__name__}: {exc}",
                "flags": ["ENGINE_EXCEPTION"],
            }
            records.append(record)
            flags_all.append((i, command, "ENGINE_EXCEPTION"))
            print(f"{i:>3}  ENGINE EXCEPTION on {command!r}: {exc}", flush=True)
            break
        flags = flag_turn(command, turn.response)
        if flags:
            flags_all.append((i, command, ";".join(flags)))

        record = {
            "index": i,
            "command": command,
            "response": turn.response,
            "action": turn.action,
            "mode": turn.mode,
            "verdict": turn.verdict,
            "confidence": turn.confidence,
            "ttp": turn.ttp,
            "ttp_name": turn.ttp_name,
            "tactic": turn.tactic,
            "tactic_label": turn.tactic_label,
            "session_tactic": turn.session_tactic,
            "posture": turn.posture,
            "malice": round(turn.malice, 4),
            "intent_confidence": round(turn.intent_confidence, 4),
            "deception_applied": turn.deception_applied,
            "semantic_used": turn.semantic_used,
            "llm_generated": turn.llm_generated,
            "candidate_count": turn.candidate_count,
            "survivors": turn.survivors,
            "uncertainty": round(turn.uncertainty, 4),
            "latency_ms": round(turn.latency_ms, 2),
            "exposures_added": sorted(set(engine.host.exposures) - before_exposures),
            "files_added": sorted(set(engine.host.files) - before_files),
            "files_removed": sorted(before_files - set(engine.host.files)),
            "flags": flags,
        }
        records.append(record)

        if not args.quiet:
            head = turn.response.replace("\n", " | ")[:88]
            print(f"{i:>3}  {turn.posture:10} m={turn.malice:5.3f} "
                  f"{str(turn.action)[:34]:34} {command[:34]:34} -> {head}",
                  flush=True)

        # Round D: `exit`/`logout` closes the session, and a closed engine refuses further
        # turns (the live shell loop checks the same flag). The harness stops there rather
        # than treating the refusal as a surface fault — the attack is over, by design.
        if getattr(turn, "closed", False):
            print(f"[round {args.role}] session closed by `{command}` at turn {i}",
                  flush=True)
            break

    # ---- write the evidence ------------------------------------------------
    with (out_dir / "transcript.jsonl").open("w", encoding="utf-8") as fh:
        for record in records:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")

    actions: dict[str, int] = {}
    postures: list[str] = []
    deceptions = 0
    for record in records:
        if record.get("action"):
            actions[record["action"]] = actions.get(record["action"], 0) + 1
        if record.get("posture"):
            postures.append(record["posture"])
        if record.get("deception_applied"):
            deceptions += 1

    summary = {
        "role": args.role,
        "battery": str(battery_path),
        "turns": len(records),
        "wall_seconds": round(time.time() - t0, 1),
        "actions": actions,
        "distinct_actions": sorted(actions),
        "posture_trajectory": postures,
        "deception_turns": deceptions,
        "exposures_start": sorted(exposures_start),
        "exposures_end": sorted(engine.host.exposures),
        "exposures_added": sorted(set(engine.host.exposures) - exposures_start),
        "flags": [{"index": i, "command": c, "flags": f} for i, c, f in flags_all],
    }
    (out_dir / "summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")

    lines = [f"# Attack transcript — role `{args.role}`", ""]
    lines.append(f"- battery: `{battery_path}` · turns: {len(records)} · "
                 f"wall: {summary['wall_seconds']}s")
    lines.append(f"- actions: {actions}")
    lines.append(f"- posture: {' -> '.join(postures) if postures else '(none)'}")
    lines.append(f"- exposures added: {summary['exposures_added'] or 'none'}")
    lines.append(f"- flags: {len(flags_all)}")
    lines.append("")
    for record in records:
        lines.append(f"## turn {record['index']}: `{record['command']}`")
        lines.append("")
        lines.append(f"- action `{record.get('action')}` · posture `{record.get('posture')}` "
                     f"· malice {record.get('malice')} · ttp `{record.get('ttp')}` "
                     f"({record.get('ttp_name')})")
        if record.get("exposures_added"):
            lines.append(f"- exposures added: {record['exposures_added']}")
        if record.get("files_added"):
            lines.append(f"- files added: {record['files_added']}")
        if record.get("flags"):
            lines.append(f"- **FLAGS: {record['flags']}**")
        lines.append("")
        lines.append("```")
        lines.append(record.get("response", record.get("error", "")))
        lines.append("```")
        lines.append("")
    (out_dir / "transcript.md").open("w", encoding="utf-8").write("\n".join(lines))

    print(f"\n[round {args.role}] {len(records)} turns · actions={summary['distinct_actions']} "
          f"· added={summary['exposures_added']} · flags={len(flags_all)}")
    for i, cmd, flag in flags_all:
        print(f"    FLAG turn {i}: {flag}  ({cmd[:60]})")
    print(f"[round {args.role}] evidence -> {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
