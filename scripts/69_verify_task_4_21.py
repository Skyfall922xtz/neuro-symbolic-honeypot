#!/usr/bin/env python3
"""Task 4.21 gate — a command that should fail must not succeed silently.

From the round-3 live report (the only live-reproduced defect): `chmod 999 /etc/passwd`
answered silence with rc=0 while every sibling error path (cat/ls/cd/rm/grep) matched GNU
exactly. GNU chmod validates the mode before touching anything. A silent success is worse
than a wrong string, because the exit-status heuristic cannot rescue a reply with no
error-shaped text in it.

What this gate pins:

1. The chmod/chown mode and owner validation, including the exit status being non-zero.
2. Existence judged over the WHOLE surface (the Task 4.17 rule), so `chmod 644 /etc/passwd`
   succeeds even though /etc/passwd is baked in and not in the session overlay.
3. The probe: it fires on the silent-success reply and stays silent on GNU's error text.
4. The live capture still covers every probe and fires zero tells.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import gnsr.eval.detectability as D  # noqa: E402
from gnsr.eval.detectability import PROBES, run_probes  # noqa: E402
from gnsr.honeypot.live_session import VirtualHost  # noqa: E402

LIVE_JSON = ROOT / "data" / "processed" / "live_transport.json"

checks: list[tuple[bool, str, str]] = []


def add(ok: object, label: str, detail: str = "") -> None:
    checks.append((bool(ok), label, detail))


def _emit(rows: list[tuple[bool, str, str]]) -> int:
    failed = 0
    for ok, label, detail in rows:
        mark = "ok  " if ok else "FAIL"
        if not ok:
            failed += 1
        print(f"  [{mark}] {label}" + (f" — {detail}" if detail else ""))
    passed = len(rows) - failed
    print(f"\n{passed}/{len(rows)} checks passed")
    return 0 if failed == 0 else 1


def main() -> int:
    host = VirtualHost()

    # 1. Validation and exit status -------------------------------------------------
    add("invalid mode" in host.run("chmod 999 /etc/passwd"),
        "chmod 999 fails with GNU's error text",
        host.run("chmod 999 /etc/passwd")[:60])
    add(host.run("chmod 999 /etc/passwd; echo $?").strip().endswith("1"),
        "and the failure carries a non-zero status")
    # `chown 999` must SUCCEED. coreutils accepts a numeric owner without looking it up, so
    # the old assertion here ("invalid user: '999'") was pinning a reply no host produces --
    # and the Task 4.20 owner/group work, which made numeric ids resolve, is what exposed it.
    add(host.run("chown 999 /etc/passwd") == "",
        "chown accepts a numeric owner without looking it up",
        host.run("chown 999 /etc/passwd")[:60])
    add(host.run("chown nosuchuser /etc/passwd").startswith("chown: invalid user"),
        "and still rejects an unknown NAME", host.run("chown nosuchuser /etc/passwd")[:60])
    add("cannot access" in host.run("chmod 755 /nonexistent"),
        "a missing target is named, as GNU names it")

    # 2. Whole-surface existence (Task 4.17's rule) ---------------------------------
    add(host.run("chmod 644 /etc/passwd") == "",
        "a valid mode on a BAKED-IN file succeeds silently")
    add(host.run("chown nobody:nogroup /etc/passwd") == "",
        "a valid owner on a baked-in file succeeds silently")
    add(host.run("touch /tmp/m; chmod 700 /tmp/m") == "",
        "a valid mode on a session-created file succeeds silently")

    # 3. The probe fires on the old behaviour, not the new --------------------------
    add(D._a_failing_command_must_not_succeed_silently(""),
        "the probe FIRES on the silent-success reply")
    add(not D._a_failing_command_must_not_succeed_silently("chmod: invalid mode: '999'"),
        "and stays silent on GNU's error text")
    add(any(p.name == "a_failing_command_must_not_succeed_silently" for p in PROBES),
        "the probe is in the suite", f"suite size {len(PROBES)}")

    # 4. The surface is clean and the live capture agrees ---------------------------
    rep = run_probes(host.run, name="VirtualHost (4.21)")
    add(rep.errors == [], "no probe errors against the fixed surface")
    add(not rep.tells, f"the suite fires ZERO tells on the fixed surface ({rep.probes} probes)")
    add(LIVE_JSON.exists(), "a live capture exists")
    if LIVE_JSON.exists():
        live = json.loads(LIVE_JSON.read_text(encoding="utf-8"))
        resp = live["detectability"]["responders"][0]
        COMMAND_PROBES = [p for p in PROBES if not p.command.startswith("<")]
        add(resp["probes"] == len(PROBES) + len(D.PREAMBLE_PROBES),
            "the live capture covers every probe (command + transport)",
            f"{resp['probes']} = {len(COMMAND_PROBES)} command + {len(D.PREAMBLE_PROBES)} transport")
        add(resp["tells"] == 0, "the live capture fires zero tells")

    return _emit(checks)


if __name__ == "__main__":
    sys.exit(main())