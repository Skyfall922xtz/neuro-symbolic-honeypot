#!/usr/bin/env python3
"""Task 4.9 gate — the Cowrie baseline capture must exist and hold together.

Checks the artifact, the two headline rates, the case-level detail, and the
report. A static baseline that accidentally "adapts" is a capture bug, not a
finding, so the Cowrie adaptation rate is asserted to be exactly zero.

Note: the local names here are `cowrie_data` / `gnsr_data` rather than
`cowrie` / `gnsr`. A local named `gnsr` shadows the importable `gnsr` package,
which made an f-string reference to it raise NameError in this environment.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data" / "processed" / "cowrie_baseline.json"
REPORT = ROOT / "reports" / "task_4_9_cowrie_baseline.md"

checks: list[tuple[bool, str, str]] = []


def add(ok: object, label: str, detail: str = "") -> None:
    checks.append((bool(ok), label, detail))


def _emit(rows: list[tuple[bool, str, str]]) -> int:
    passed = sum(1 for ok, _, _ in rows if ok)
    for ok, label, detail in rows:
        mark = "PASS" if ok else "FAIL"
        print(f"  [{mark}] {label}" + (f" — {detail}" if detail else ""))
    print(f"\n{passed}/{len(rows)} checks passed")
    return 0 if passed == len(rows) else 1


def rate(rows: list[dict], key: str) -> float:
    return sum(1 for r in rows if r[key]) / len(rows) if rows else 0.0


def main() -> int:
    add(OUT.exists(), "baseline artifact written", OUT.name)
    if not OUT.exists():
        return _emit(checks)

    data = json.loads(OUT.read_text(encoding="utf-8"))
    cowrie_data = data.get("cowrie") or {}
    gnsr_data = data.get("gnsr") or {}

    cowrie_repertoire = cowrie_data.get("repertoire", [])
    gnsr_repertoire = gnsr_data.get("repertoire", [])
    cowrie_det = cowrie_data.get("determinism", [])
    gnsr_det = gnsr_data.get("determinism", [])
    cowrie_adapt = cowrie_data.get("adaptation", [])
    gnsr_adapt = gnsr_data.get("adaptation", [])

    # --- the capture actually ran on both sides ---------------------------
    add(cowrie_data.get("available") is True, "Cowrie was reachable",
        str(cowrie_data.get("error", "ok"))[:60])
    add(len(cowrie_repertoire) == 13, "Cowrie repertoire captured",
        f"{len(cowrie_repertoire)}/13")
    add(len(gnsr_repertoire) == 13, "GNSR repertoire captured",
        f"{len(gnsr_repertoire)}/13")

    # --- determinism: both are reproducible --------------------------------
    add(rate(cowrie_det, "identical") == 1.0, "Cowrie is fully deterministic",
        f"{rate(cowrie_det, 'identical'):.0%}")
    add(rate(gnsr_det, "identical") == 1.0,
        "GNSR is fully deterministic within a fixed context",
        f"{rate(gnsr_det, 'identical'):.0%}")

    # --- the finding: static vs adaptive -----------------------------------
    cowrie_adapts = rate(cowrie_adapt, "adapted")
    gnsr_adapts = rate(gnsr_adapt, "adapted")
    add(cowrie_adapts == 0.0, "Cowrie adapts to NOTHING (the static property)",
        f"{cowrie_adapts:.0%} — must be exactly 0")
    add(gnsr_adapts > 0.0, "GNSR adapts to context", f"{gnsr_adapts:.0%}")
    add(gnsr_adapts > cowrie_adapts, "GNSR adapts strictly more than Cowrie",
        f"{gnsr_adapts:.0%} vs {cowrie_adapts:.0%}")

    # --- the credential case is the headline, and it must be specific ------
    def case(rows: list[dict], label: str) -> dict | None:
        return next((r for r in rows if r["case"] == label), None)

    cred_cowrie = case(cowrie_adapt, "credential access")
    cred_gnsr = case(gnsr_adapt, "credential access")
    add(cred_cowrie is not None and cred_gnsr is not None,
        "credential-access case present")
    if cred_cowrie is not None and cred_gnsr is not None:
        add(cred_cowrie["adapted"] is False,
            "Cowrie serves the same shadow answer regardless of context")
        add(cred_cowrie["cold"] == cred_cowrie["primed"],
            "Cowrie's cold and primed answers are byte-identical")
        add(cred_gnsr["adapted"] is True,
            "GNSR denies the shadow read cold and serves it when primed")
        add("Permission denied" in cred_gnsr["cold"],
            "GNSR's cold answer withholds the credential store")
        add("Permission denied" not in cred_gnsr["primed"],
            "GNSR's primed answer releases the credential store")

    # --- no capture was poisoned by a hanging command ----------------------
    poisoned = [
        row for row in (cowrie_adapt + gnsr_adapt)
        if "password:" in row["cold"].lower() or "password:" in row["primed"].lower()
    ]
    add(not poisoned, "no capture contains a pending password prompt",
        f"{len(poisoned)} poisoned" if poisoned else "clean")

    # --- Cowrie cannot produce the surfaces GNSR fabricates ----------------
    cowrie_by_cmd = {r["command"]: r["response"] for r in cowrie_repertoire}
    gnsr_by_cmd = {r["command"]: r["response"] for r in gnsr_repertoire}
    for command in ("ip route", "systemctl status backup-agent"):
        add("command not found" in cowrie_by_cmd.get(command, ""),
            f"Cowrie cannot answer {command!r}",
            cowrie_by_cmd.get(command, "")[:34])
        add("command not found" not in gnsr_by_cmd.get(command, ""),
            f"GNSR fabricates a plausible answer to {command!r}",
            gnsr_by_cmd.get(command, "")[:34])

    # --- the report says what it found -------------------------------------
    add(REPORT.exists() and REPORT.stat().st_size > 1200, "report written", REPORT.name)
    text = REPORT.read_text(encoding="utf-8").lower() if REPORT.exists() else ""
    for phrase in ("static/dumb honeypot baseline", "deterministic", "adapts to context",
                   "pure function of the command", "no inferred intent", "limitations"):
        add(phrase in text, f"report discusses: {phrase}")

    return _emit(checks)


if __name__ == "__main__":
    sys.exit(main())
