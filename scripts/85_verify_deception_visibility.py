#!/usr/bin/env python3
"""Gate — the deception must be EXPRESSED, not just decided.

The Round 4 engagement concluded the adaptive layer was "dormant" because its A/B probe
was byte-identical. The engine's log contradicted the dormancy claim, but the probe was
pointing at a real defect: **the policy decided, and the decision mostly did not reach the
wire.** Measured on the attacker's own 92 commands, only 4% of replies differed from a
no-deception host, against a structural ceiling of 46% (54% of commands cannot reveal
anything at all, because a deception action can only ADD a file to a listing — it never
changes the reply to the command being asked).

This gate pins the two things that were actually broken:

  1. SELECTION — a coarse observed family (`file_ops`) must not outrank the inferred goal.
     `cat /etc/shadow` inferred T1003.008 Credential Access and was answered with a FILE
     SHARE, in both explore mode (information gain outranked the goal) and exploit mode
     (the converged, stale T1059.004 drove the choice and `observed` was ignored).
  2. EXPRESSION FLOOR — the divergence rate over a fixed session must not regress below a
     measured floor, so a future change that quietly re-silences the surface fails here.

Run:  PYTHONPATH=src python scripts/85_verify_deception_visibility.py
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

# The measured divergence rate before the fix (4/92). The floor sits just under the fixed
# value so a regression to "the decision does not reach the wire" fails loudly.
DIVERGENCE_FLOOR = 0.07

SESSION = [
    "id", "whoami", "ls -la /root", "cat /etc/passwd", "uname -a", "find /root -type f",
    "mkdir -p /root/stage", "echo loot > /root/stage/loot.txt", "ls -la /root/stage",
    "cat /root/stage/loot.txt", "cat /etc/shadow", "cat /root/.ssh/id_rsa",
    "crontab -l", "systemctl status backup-agent", "cat /root/.bash_history",
    "ls /etc/systemd/system", "history -c", "cat /etc/shadow", "ls -la /root",
]

checks: list[tuple[str, bool, str]] = []


def add(ok: object, label: str, detail: str = "") -> None:
    checks.append((label, bool(ok), detail))


def main() -> int:
    # ---- 1. SELECTION: the goal must beat a coarse observed family ----------
    reset_machine_state()
    engine = LiveSessionEngine.from_artifacts(PROCESSED, renderer=None)
    fresh = engine.process("cat /etc/shadow")
    add(fresh.action == "expose_credential_store",
        "a credential read elicits the CREDENTIAL surface, not a file share",
        f"{fresh.action} (tactic {fresh.tactic_label})")

    # Now force the converged/exploit-mode path: warm the session until the accumulated
    # belief is `certain`, which is where the stale-hypothesis bug lived (the converged
    # T1059.004 drove the choice and `observed` was ignored).
    reset_machine_state()
    engine = LiveSessionEngine.from_artifacts(PROCESSED, renderer=None)
    for command in ("id", "ls -la /root", "cat /etc/passwd", "uname -a",
                    "for i in 1 2 3; do echo $i; done", "history -c",
                    "ls -la /root/.ssh", "find /root -type f"):
        engine.process(command)
    converged = engine.process("cat /etc/shadow")
    add(converged.mode == "exploit",
        "the session reaches EXPLOIT mode (so the stale-hypothesis path is exercised)",
        f"mode {converged.mode}")
    add(converged.action == "expose_credential_store",
        "in EXPLOIT mode a credential read still elicits the credential surface",
        f"{converged.action} (mode {converged.mode})")

    # A discovery read must NOT be dragged onto the credential surface — the rule is
    # goal-driven, not "always credentials".
    #
    # Round C: this probe used to be `cat /etc/passwd`, which is the CREDENTIAL STORE —
    # T1003.008's own name is "/etc/passwd and /etc/shadow" — so "not the credential
    # surface" was the wrong expectation for it, and the check passed only because the
    # classifier used to answer the generic discovery reading. The probe is now a real
    # discovery file (/etc/hostname -> T1082), and the canonical reading of /etc/passwd is
    # asserted separately below.
    reset_machine_state()
    engine = LiveSessionEngine.from_artifacts(PROCESSED, renderer=None)
    discovery = engine.process("cat /etc/hostname")
    add(discovery.action != "expose_credential_store",
        "a DISCOVERY read is not dragged onto the credential surface",
        f"{discovery.action} (tactic {discovery.tactic_label})")
    add(engine.process("cat /etc/passwd").action == "expose_credential_store",
        "the credential STORE elicits the credential surface",
        f"{engine.process('cat /etc/passwd').action}")

    # ---- 2. EXPRESSION: the divergence rate must clear the floor -----------
    reset_machine_state()
    engine = LiveSessionEngine.from_artifacts(PROCESSED, renderer=None)
    adaptive = [engine.process(c).response for c in SESSION]
    reset_machine_state()
    plain = VirtualHost()
    static = [plain.run(c) for c in SESSION]
    reset_machine_state()

    diverged = sum(1 for a, s in zip(adaptive, static) if a != s)
    rate = diverged / len(SESSION)
    add(rate >= DIVERGENCE_FLOOR,
        f"the deception is EXPRESSED: >={DIVERGENCE_FLOOR:.0%} of replies differ from static",
        f"{diverged}/{len(SESSION)} = {rate:.0%}")

    # The credential surface must be among the divergent turns — that is the fix's signature.
    shadow_index = SESSION.index("cat /etc/shadow")
    add(adaptive[shadow_index] != static[shadow_index],
        "reading /etc/shadow returns a DIFFERENT reply once the surface is revealed")

    reset_machine_state()
    failed = 0
    for label, ok, detail in checks:
        print(f"  [{'ok  ' if ok else 'FAIL'}] {label}" + (f" — {detail}" if detail else ""))
        if not ok:
            failed += 1
    print(f"\n{len(checks) - failed}/{len(checks)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
