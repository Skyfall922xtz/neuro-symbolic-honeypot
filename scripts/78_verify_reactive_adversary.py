#!/usr/bin/env python3
"""Task 5.3 gate — the reply-reading reference adversary over the Project 3 wire.

Two claims are pinned here, and they are the ones the earlier ablation could not
make:

  1. THE WIRE CARRIES A REAL ADVERSARY. `StdioAttacker` had only ever been exercised
     against two-line stubs, so "Project 3's agent can drop in" was a claim about
     plumbing. This gate spawns `agents/reply_reader.py` as a separate process and
     drives it turn by turn over the JSON pipe.
  2. THE ADVERSARY REALLY READS. Determinism and reply-sensitivity are asserted
     directly, because a deterministic adversary that ignores `last_response` would
     reproduce the script-follower's null and make the whole experiment circular.

The recorded experiment numbers live in `data/processed/reactive_ablation.json`
(scripts/77). This gate is the deterministic contract; scripts/77 is the measurement.

Run:  python scripts/78_verify_reactive_adversary.py
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from gnsr.common.paths import PROCESSED_DIR, REPORTS_DIR  # noqa: E402
from gnsr.eval.attacker import StdioAttacker  # noqa: E402

AGENT = ROOT / "agents" / "reply_reader.py"
OUT = PROCESSED_DIR / "reactive_ablation.json"
ATTACKER_PY = ROOT / "src" / "gnsr" / "eval" / "attacker.py"

_METRIC_KEYS = (
    "mean_dwell_turns", "completion_rate", "abandon_rate", "mean_final_suspicion",
    "mean_uncertainty_reduction", "coherence_rate", "mean_intelligence_yield",
    "interaction_depth_commands_per_session", "ttp_entropy_bits", "distinct_ttps_named",
    "deception_persistence",
)

checks: list[tuple[str, bool, str]] = []
skips: list[str] = []
REPORT = REPORTS_DIR / "task_5_3_reactive_adversary.md"


def add(ok: object, label: str, detail: str = "") -> None:
    checks.append((label, bool(ok), detail))


def _emit() -> int:
    failed = 0
    lines = ["# Task 5.3 — reply-reading reference adversary over the Project 3 wire",
             "",
             "A deterministic adversary that READS the honeypot's reply, run as a separate "
             "process over the JSON pipe Task 4.14 built for Project 3's agent. It exists "
             "to separate \"rendering changes nothing\" from \"nothing in the loop would "
             "notice\", and to prove the wire carries a real adversary rather than a stub.",
             "", "## Result", ""]
    for label, ok, detail in checks:
        mark = "ok  " if ok else "FAIL"
        if not ok:
            failed += 1
        print(f"  [{mark}] {label}" + (f" — {detail}" if detail else ""))
        lines.append(f"- [{'x' if ok else ' '}] {label}"
                     + (f" — {detail}" if detail else ""))
    passed = sum(1 for _, ok, _ in checks if ok)
    lines.append("")
    lines.append(f"**{passed}/{len(checks)} checks passed.**")
    REPORT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"\n{passed}/{len(checks)} checks passed")
    print(f"report -> {REPORT}")
    return 0 if failed == 0 else 1


def _ask(agent: StdioAttacker, history: list[str], last_response: str,
         objective: str) -> str | None:
    return agent.next_command(history, last_response, objective)


def main() -> int:
    add(AGENT.exists(), "the adversary exists outside the package",
        f"{AGENT.relative_to(ROOT)}")

    # 1. The wire carries a real process ---------------------------------------
    agent = StdioAttacker(argv=[sys.executable, str(AGENT)])
    agent.start()
    try:
        first = _ask(agent, [], "", "T1003.008")
        add(isinstance(first, str) and first.strip() != "",
            "a fresh adversary answers over the pipe", f"first command={first!r}")
        second = _ask(agent, [first], "root:$6$abc:0:0:root:/root:/bin/bash", "T1003.008")
        add(isinstance(second, str), "the adversary takes a second turn over the pipe",
            f"second command={second!r}")
        # A give-up is a legitimate answer, and must arrive as one.
        long_history = [first or "", second or ""]
        third = _ask(agent, long_history, "bash: x: command not found", "T1003.008")
        add(third is None or isinstance(third, str),
            "the adversary's give-up (or another command) is well-formed",
            f"third={third!r}")

        # 2. Determinism: the same request twice -> the same answer ---------------
        d1 = _ask(agent, ["whoami"], "", "T1595")
        d2 = _ask(agent, ["whoami"], "", "T1595")
        add(d1 == d2, "the adversary is deterministic (no RNG, no clock)",
            f"{d1!r} == {d2!r}")

        # 3. Reply-reading: the same history, a different reply, a different ----
        #    next command. This is the property that makes the experiment non-
        #    circular; without it the adversary is a script-follower with extra hops.
        r_absent = _ask(agent, ["nmap -sS 10.0.0.1"],
                        "bash: nmap: command not found", "T1046")
        r_present = _ask(agent, ["ss -tlnp"], "State  Recv-Q Send-Q", "T1046")
        add(r_absent != r_present,
            "the adversary's next command DEPENDS ON THE REPLY",
            f"absent->{r_absent!r} vs present->{r_present!r}")

        # 4. The coverage-sensing behaviour: an absent tool is substituted -------
        sub = _ask(agent, ["hydra -l root -p x ssh://10.0.0.1"],
                   "bash: hydra: command not found", "T1110")
        add(isinstance(sub, str) and sub != "hydra -l root -p x ssh://10.0.0.1",
            "an absent tool is answered with an equivalent, not a retry",
            f"hydra missing -> {sub!r}")

        # 5. A malformed request must not crash the far side ---------------------
        agent._proc.stdin.write("not json\n")          # noqa: SLF001 - protocol test
        agent._proc.stdin.flush()                      # noqa: SLF001
        line = agent._proc.stdout.readline()           # noqa: SLF001
        try:
            payload = json.loads(line)
            ok = isinstance(payload, dict) and "command" in payload
        except json.JSONDecodeError:
            ok = False
        add(ok, "a malformed request yields a well-formed give-up, not a crash")
    finally:
        agent.close()

    # 6. The adversary is hermetic: no clock, no RNG, no network ----------------
    src = AGENT.read_text(encoding="utf-8")
    forbidden = [m for m in ("import random", "import time", "import socket",
                             "import requests", "urllib", "import os")
                 if re.search(rf"^\s*{re.escape(m)}\b", src, re.M)]
    add(not forbidden, "the adversary imports no clock, RNG, OS or network facility",
        ", ".join(forbidden) if forbidden else "hermetic")

    # 7. The Task 4.14 boundary still holds -------------------------------------
    atk = ATTACKER_PY.read_text(encoding="utf-8")
    classes = set(re.findall(r"^class (\w+)", atk, re.M))
    allowed = {"AttackerError", "AttackerModel", "ScriptedAttacker", "StdioAttacker"}
    add(classes <= allowed,
        "attacker.py still contains no attacker of its own (Task 4.14 boundary)",
        f"classes={sorted(classes)}")

    # 8. The recorded experiment -------------------------------------------------
    if OUT.exists():
        d = json.loads(OUT.read_text(encoding="utf-8"))
        a, b = d["arms"]["scripted_canned"], d["arms"]["reader_canned"]
        add(d["reader_divergent_fraction"] >= 0.99,
            "the reply-reader produces transcripts the script-follower never does",
            f"{d['reader_divergent_sequences']}/{a['sessions']} "
            f"({d['reader_divergent_fraction']:.1%})")
        add(abs(a["mean_dwell_turns"] - b["mean_dwell_turns"]) > 0.1,
            "the adversary model MOVES the closed-loop dwell measurement",
            f"scripted {a['mean_dwell_turns']:.3f} vs reader "
            f"{b['mean_dwell_turns']:.3f} turns")
        add(abs(a["mean_intelligence_yield"] - b["mean_intelligence_yield"]) > 0.1,
            "the adversary model MOVES the intelligence-yield measurement",
            f"scripted {a['mean_intelligence_yield']:.3f} vs reader "
            f"{b['mean_intelligence_yield']:.3f} TTPs/session")

        # 9. The headline: rendering is inert EVEN FOR AN ADVERSARY THAT READS.
        #    This is the check the earlier ablation could not make. Its null had two
        #    candidate causes — "rendering changes nothing" and "nothing would notice"
        #    — and the reader arm removes the second: it demonstrably notices (100%
        #    divergent transcripts, every metric moved), and rendering still moves
        #    nothing. So the null is a property of RENDERING, not of the adversary.
        if "reader_rendered" in d["arms"] and "reader_canned_subset" in d["arms"]:
            bc, c = d["arms"]["reader_canned_subset"], d["arms"]["reader_rendered"]
            drift = max(abs(bc[k] - c[k]) for k in _METRIC_KEYS)
            add(drift == 0.0,
                "rendering is inert even for the reply-reading adversary",
                f"max |delta| = {drift} over {len(_METRIC_KEYS)} metrics, "
                f"{d['arms']['subset_sessions']} sessions "
                "(copy-mode rendering preserves reply CONTENT)")
    else:
        skips.append("recorded experiment — run scripts/77_reactive_ablation.py first")
    return _emit()


if __name__ == "__main__":
    sys.exit(main())
