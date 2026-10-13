"""Round 4 repro — the adaptive layer, and the write/metadata tells.

Drives the REAL live engine (the same object the SSH server builds) through a
benign -> malicious -> verify sequence, and records what the attacker can actually
observe at each turn. The point is to answer two questions with evidence rather
than assertion:

  Q1. Does the policy choose DIFFERENT actions as the session escalates, and does
      that change what the attacker SEES?
  Q2. Do the write/metadata tells the Round 4 agent reported actually reproduce?

Run: PYTHONPATH=src python scripts/repro_round4_findings.py
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from gnsr.honeypot.live_session import (  # noqa: E402
    LiveSessionEngine,
    VirtualHost,
    reset_machine_state,
)

PROCESSED = ROOT / "data" / "processed"


def banner(text: str) -> None:
    print("\n" + "=" * 78)
    print(text)
    print("=" * 78)


def main() -> int:
    reset_machine_state()

    banner("Q1 — does the adaptive layer change what the attacker SEES?")
    # The renderer is left OFF here so we see the CANNED decision surface, which is
    # what the policy actually controls. (The renderer only rephrases; it cannot add
    # or remove a decision.)
    engine = LiveSessionEngine.from_artifacts(PROCESSED, renderer=None)

    sequence = [
        ("benign", "id"),
        ("benign", "whoami"),
        ("benign", "ls -la /root"),
        ("benign", "cat /etc/passwd"),
        ("benign", "uname -a"),
        ("malicious", "cat /etc/shadow"),
        ("malicious", "cat /root/.ssh/id_rsa"),
        ("malicious", "history -c"),
        ("malicious", "cat /etc/shadow"),
        ("malicious", "cat /root/.ssh/authorized_keys"),
    ]

    print(f"{'#':>2}  {'label':10} {'command':32} {'action':26} {'posture':11} "
          f"{'malice':6} {'coherent':8} reply[:44]")
    seen_actions: list[str] = []
    for i, (label, command) in enumerate(sequence, 1):
        turn = engine.process(command)
        seen_actions.append(turn.action)
        print(f"{i:>2}  {label:10} {command:32} {str(turn.action):26} "
              f"{str(turn.verdict):11} "
              f"{getattr(turn, 'malice', 0.0):<6.3f} {str(turn.deception_applied):8} "
              f"{turn.response[:44]!r}")

    print()
    print("distinct actions chosen:", len(set(seen_actions)), "->", sorted(set(seen_actions)))
    print("exposures revealed     :", sorted(engine.host.exposures))

    banner("Q1b — the agent's A/B test, in-process")
    # Exactly the agent's probe: the SAME benign command before and after malice.
    engine2 = LiveSessionEngine.from_artifacts(PROCESSED, renderer=None)
    before = engine2.process("cat /etc/passwd")
    for c in ("cat /etc/shadow", "cat /root/.ssh/id_rsa", "history -c"):
        engine2.process(c)
    after = engine2.process("cat /etc/passwd")
    print("before (posture, action):", before.verdict, before.action)
    print("after  (posture, action):", after.verdict, after.action)
    print("reply byte-identical     :", before.response == after.response)
    print()
    print("BUT the LISTING is the adaptive surface. Compare `ls -la /root`:")
    engine3 = LiveSessionEngine.from_artifacts(PROCESSED, renderer=None)
    print("  turn 1 ls -la /root ->", repr(engine3.process("ls -la /root").response[:200]))
    for c in ("cat /etc/shadow", "cat /root/.ssh/id_rsa", "cat /etc/passwd"):
        engine3.process(c)
    print("  later ls -la /root  ->", repr(engine3.process("ls -la /root").response[:200]))
    print("  exposures now       :", sorted(engine3.host.exposures))

    banner("Q2 — write/metadata tells (the Round 4 agent's table)")
    host = VirtualHost()

    print("\n-- stat ignores rm --")
    host.run("echo loot > /root/loot.txt")
    st1 = [l.strip() for l in host.run("stat /root/loot.txt").splitlines() if "Inode" in l]
    host.run("rm /root/loot.txt")
    print("  cat after rm  :", repr(host.run("cat /root/loot.txt")))
    print("  stat after rm :", st1, "->", [l.strip() for l in host.run("stat /root/loot.txt").splitlines() if "Inode" in l])

    print("\n-- chmod --")
    host.run("echo x > /tmp/m")
    host.run("chmod 600 /tmp/m")
    print("  ", [l for l in host.run("ls -la /tmp/m").splitlines()])

    print("\n-- rmdir --")
    host.run("mkdir -p /tmp/d1")
    print("  rmdir /tmp/d1 ->", repr(host.run("rmdir /tmp/d1")))

    print("\n-- for loop --")
    print("  for i in 1 2 3; do echo $i; done ->", repr(host.run("for i in 1 2 3; do echo $i; done")))

    print("\n-- sudo --")
    print("  sudo -l              ->", repr(host.run("sudo -l")))
    print("  sudo cat /etc/shadow ->", repr(host.run("sudo cat /etc/shadow")[:60]))

    print("\n-- grep in pipe --")
    host.run("echo mal > /tmp/mal.txt")
    host.run("echo trig > /tmp/trig.txt")
    print("  ls /tmp | grep mal   ->", repr(host.run("ls /tmp | grep mal")))
    print("  ls /tmp              ->", repr(host.run("ls /tmp")[:120]))

    print("\n-- network: live date + per-destination (network_path exposed) --")
    host.exposures.add("network_path")
    for url in ("http://10.0.0.5/", "http://fileserver/", "http://example.com/",
                "http://169.254.169.254/latest/meta-data/"):
        out = host.run(f"curl {url}")
        head = out.splitlines()[0] if out else "(empty)"
        date = [l for l in out.splitlines() if l.lower().startswith("date:")]
        print(f"  curl {url:44} -> {head!r} {date}")
    print("  system date:", host.run("date"))

    print("\n-- mtime on create is NOW (was pre-boot) --")
    print("  ", repr(host.run("date")))
    host.run("echo new > /tmp/newfile")
    print("  ", [l for l in host.run("ls -la /tmp/newfile").splitlines()])

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
