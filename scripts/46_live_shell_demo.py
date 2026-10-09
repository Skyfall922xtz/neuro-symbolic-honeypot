"""Local, interactive demo of the contained live-session core.

This runner reads lines from the current terminal and prints synthetic responses plus a
compact defender trace. It does not create network listeners or run submitted commands.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR  # noqa: E402
from gnsr.honeypot.live_session import LiveSessionEngine, MAX_COMMAND_LENGTH  # noqa: E402


def main() -> int:
    engine = LiveSessionEngine.from_artifacts(PROCESSED_DIR)
    print("GN-SR simulated honeypot terminal")
    print("Commands are data only; nothing runs on the host. Type 'help' or 'exit'.")
    print("This demo is local-only. No SSH listener is started.\n")

    while not engine.closed:
        try:
            line = input(f"{engine.host.user}@{engine.host.hostname}:{engine.host.cwd}$ ")
        except (EOFError, KeyboardInterrupt):
            print("\nDemo session ended.")
            break
        if len(line) > MAX_COMMAND_LENGTH:
            print(f"Input rejected: limit is {MAX_COMMAND_LENGTH} characters.\n")
            continue
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in line):
            print("Input rejected: control characters are not allowed.\n")
            continue
        if not line.strip():
            continue

        try:
            turn = engine.process(line)
        except (TypeError, ValueError, RuntimeError) as exc:
            print(f"Input rejected: {exc}\n")
            continue

        if turn.response:
            print(turn.response)
        names = ", ".join(
            f"{item['technique_id']} ({item['name'] or 'unknown'})"
            for item in turn.top_candidates[:3]
        ) or "none"
        print(
            f"[defender] action={turn.action} mode={turn.mode} verdict={turn.verdict} "
            f"confidence={turn.confidence:.3f} candidates={turn.candidate_count} "
            f"survivors={turn.survivors} latency={turn.latency_ms:.2f}ms"
        )
        print(f"[defender] top candidates: {names}\n")

    print(f"Session {engine.session_id}: {len(engine.observations)} command(s) observed.")
    print("No submitted command was executed by the host.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
