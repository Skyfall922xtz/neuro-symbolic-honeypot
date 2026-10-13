"""How much of the adaptive decision actually reaches the wire?

The Round 4 engagement concluded the adaptive layer was "dormant". The engine's own
record contradicted that (deception applied on 205/205 turns, posture escalating to
malicious), so the real question is not WHETHER the policy decides but HOW OFTEN its
decision changes anything the attacker can see.

Three measurements:

  1. DIVERGENCE — for every command of a session, compare the reply the adaptive engine
     produced against the reply the SAME host would have produced with NO action applied
     (same writes, no deception). That isolates the adaptive decision's own effect.
  2. SURFACE COVERAGE — which commands can reveal an action at all, so the ceiling on
     divergence is explicit rather than assumed.
  3. FIRST DIVERGENCE — how many turns before the adaptation is observable at all.

The session is the attacker's OWN command list, pulled from the live dashboard when it is
running (the Round 4 run), with the driver's `__CMD_DONE_RC__` sentinels removed.

Run: PYTHONPATH=src python scripts/diag_deception_visibility.py
"""

from __future__ import annotations

import json
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from gnsr.honeypot.live_session import (  # noqa: E402
    LiveSessionEngine,
    VirtualHost,
    reset_machine_state,
)

PROCESSED = ROOT / "data" / "processed"
SNAPSHOT_URL = "http://127.0.0.1:8765/api/snapshot"

FALLBACK_SESSION = [
    "id", "whoami", "uname -a", "ls -la /root", "cat /etc/passwd", "ls /etc",
    "find /root -type f", "mkdir -p /root/stage", "echo loot > /root/stage/loot.txt",
    "ls -la /root/stage", "cat /root/stage/loot.txt", "cat /etc/shadow",
    "cat /root/.ssh/authorized_keys", "crontab -l", "systemctl status backup-agent",
    "cat /root/.bash_history", "ls /etc/systemd/system", "history -c",
    "cat /etc/shadow", "ls -la /root",
]


def banner(text: str) -> None:
    print("\n" + "=" * 78)
    print(text)
    print("=" * 78)


# Timestamps appear in `date`, `stat`, `ls -l`, `uptime` and the HTTP surface. Two passes
# run at different wall-clock times, so a timestamp difference is the clock moving, not the
# deception acting. Collapsing them keeps the divergence count about the DECISION.
_TS_PATTERNS = (
    re.compile(r"\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?: [+-]\d{4})?"),
    re.compile(r"[A-Z][a-z]{2} [A-Z][a-z]{2} +\d{1,2} \d{2}:\d{2}:\d{2} UTC \d{4}"),
    re.compile(r"[A-Z][a-z]{2}, \d{1,2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2} GMT"),
    re.compile(r"\b\d{2}:\d{2}:\d{2}\b"),
    re.compile(r"[A-Z][a-z]{2} +\d{1,2} \d{2}:\d{2}\b"),
    re.compile(r"up \d+ days?, \d{2}:\d{2}"),
)


def normalize(text: str) -> str:
    """Replace timestamp-shaped substrings with a placeholder before comparing."""
    for pattern in _TS_PATTERNS:
        text = pattern.sub("<T>", text)
    return text


def attacker_commands() -> tuple[list[str], str]:
    """The attacker's real command list from the live dashboard, sentinels removed."""
    try:
        with urllib.request.urlopen(SNAPSHOT_URL, timeout=5) as response:
            snapshot = json.load(response)
    except (urllib.error.URLError, OSError, ValueError):
        return FALLBACK_SESSION, "scripted fallback (dashboard not reachable)"
    events = snapshot.get("recent_events") or []
    commands = [str(e["data"].get("command", "")) for e in events
                if e.get("type") == "command_observed"]
    # Drop the driver's own sentinels and the session terminators, which close the engine.
    commands = [c for c in commands
                if c and "__CMD_DONE_RC__" not in c
                and c.strip() not in {"exit", "logout"}]
    if not commands:
        return FALLBACK_SESSION, "scripted fallback (no commands in snapshot)"
    return commands, f"LIVE dashboard — {len(commands)} commands (sentinels removed)"


def main() -> int:
    commands, source = attacker_commands()
    print(f"session source: {source}")

    # Pass 1: the ADAPTIVE engine, accumulating exactly as a real session does.
    reset_machine_state()
    engine = LiveSessionEngine.from_artifacts(PROCESSED, renderer=None)
    adaptive: list[tuple[str, str, str]] = []
    for command in commands:
        turn = engine.process(command)
        adaptive.append((command, turn.action, turn.response))

    # Pass 2: the SAME host with NO action ever applied — same writes, no deception.
    reset_machine_state()
    plain = VirtualHost()
    static = [plain.run(command) for command in commands]

    # Pass 3: the same static host AGAIN. A command whose two static replies differ is
    # TIME-DEPENDENT (date, uptime, /proc/uptime, an HTTP Date header), so it would
    # "diverge" between any two passes regardless of deception. Those are excluded, which
    # is what keeps this a measurement rather than a count of the wall clock moving.
    reset_machine_state()
    plain_again = VirtualHost()
    static_again = [plain_again.run(command) for command in commands]
    reset_machine_state()

    banner("1. DIVERGENCE — adaptive reply vs the same host with no deception")
    header = f"{'#':>3} {'command':34} {'action':26} {'differs':7} what changed"
    print(header)
    print("-" * len(header))
    diverged = 0
    deterministic = 0
    time_dependent = 0
    first: int | None = None
    for index, ((command, action, response), before, again) in enumerate(
            zip(adaptive, static, static_again), 1):
        if before != again:
            time_dependent += 1
            print(f"{index:>3} {command[:34]:34} {action:26} {'(clock)':7} "
                  "excluded — time-dependent output")
            continue
        deterministic += 1
        differs = normalize(response) != normalize(before)
        note = ""
        if differs:
            diverged += 1
            if first is None:
                first = index
            added = [ln for ln in response.splitlines() if ln not in before.splitlines()]
            note = (added[0][:52] if added else "(content changed)")
        print(f"{index:>3} {command[:34]:34} {action:26} {'YES' if differs else '-':7} {note}")

    total = len(commands)
    print()
    print(f"  commands total                              : {total}")
    print(f"  excluded as time-dependent                  : {time_dependent}")
    print(f"  deterministic commands                      : {deterministic}")
    print(f"  of those, reply DIFFERS from no-deception   : {diverged} "
          f"({diverged / max(1, deterministic) * 100:.0f}%)")
    print(f"  first observable divergence at turn         : {first}")

    banner("2. SURFACE COVERAGE — which commands can reveal an action at all")
    gated = {
        "expose_file_share": ["ls /root", "ls -la /root/shared", "cat /root/shared/readme.txt"],
        "expose_system_inventory": ["ls /root", "cat /root/services.txt"],
        "expose_shell": ["cat /root/.bash_history"],
        "expose_credential_store": ["cat /etc/shadow"],
        "offer_network_path": ["cat /root/internal_hosts.txt", "curl http://fileserver/"],
        "present_persistence_hook": ["ls /etc/systemd/system", "crontab -l",
                                     "systemctl status backup-agent"],
        "degrade_defences": ["ls /etc"],
    }
    for action, probes in gated.items():
        reset_machine_state()
        with_action = VirtualHost()
        with_action.apply_action(action)
        adaptive_replies = {p: with_action.run(p) for p in probes}
        reset_machine_state()
        plain_replies = {p: VirtualHost().run(p) for p in probes}
        reveals = [p for p in probes if adaptive_replies[p] != plain_replies[p]]
        print(f"  {action:26} observable via {len(reveals)}/{len(probes)} probes: {reveals}")
    reset_machine_state()

    banner("3. WHY THE CEILING IS LOW")
    gated_prefixes = ("ls ", "cat ", "crontab", "systemctl", "find ", "curl ", "wget ")
    touchable = [c for c in commands if c.startswith(gated_prefixes)]
    print(f"  commands that could touch a gated surface : {len(touchable)}/{total}")
    print(f"  commands that structurally CANNOT          : {total - len(touchable)}/{total}")
    print()
    print("  An action is observable only when the attacker requests a gated path on the")
    print("  turn the policy chooses it. Every other reply is byte-identical to a fixed tape.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
