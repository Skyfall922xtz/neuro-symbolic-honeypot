#!/usr/bin/env python3
"""Task 4.19 gate — timing as a fingerprinting channel.

What this gate exists to catch:

1. **A metric that reports "no disk penalty" for everything.** The control sleeps for the
   disk-touching commands, so it must show a large penalty and NO tells. Without that check,
   the headline number is indistinguishable from a broken instrument — the project's standing
   convention, and the reason Task 4.13's probe suite is asserted against a plausible host.
2. **A broken responder scoring as fast.** A responder that raises is an ERROR, never an
   instant reply. Otherwise a honeypot that crashes would look undetectable.
3. **Over-reading the number.** `disk_work_evident` is False both for a fabricated responder
   and for an ambiguous one, because a constant transport delay compresses the penalty. The
   gate asserts the artifact carries the flag and the report states the limit in words.
4. **The report drifting from the artifact.** The timing section of
   `task_4_13_deception.md` is generated from `deception.json`, so the gate checks the
   artifact carries the numbers the prose quotes.
"""

from __future__ import annotations

import json
import random
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from gnsr.eval.timing import (  # noqa: E402
    DISK_TOUCHING,
    MEMORY_ONLY,
    IMPLAUSIBLE_FLOOR_MS,
    measure,
)
from gnsr.honeypot.live_session import VirtualHost  # noqa: E402

MODULE = ROOT / "src" / "gnsr" / "eval" / "timing.py"
DECEPTION_JSON = ROOT / "data" / "processed" / "deception.json"
STUDY = ROOT / "scripts" / "57_deception_study.py"
REPORT = ROOT / "reports" / "task_4_13_deception.md"
TASK_REPORT = ROOT / "reports" / "task_4_19_timing.md"

checks: list[tuple[bool, str, str]] = []


def add(ok: object, label: str, detail: str = "") -> None:
    checks.append((bool(ok), label, detail))


def _emit(rows: list[tuple[bool, str, str]]) -> int:
    passed = sum(1 for ok, _, _ in rows if ok)
    for ok, label, detail in rows:
        print(f"  [{'PASS' if ok else 'FAIL'}] {label}" + (f" — {detail}" if detail else ""))
    print(f"\n{passed}/{len(rows)} checks passed")
    return 0 if passed == len(rows) else 1


def _jittered_sleep(base_ms: float) -> None:
    """Sleep for `base_ms` plus genuine scheduler jitter.

    A real host's latency is a function of work it actually does; this control fakes the
    mean but cannot fake the *spread* — so the spread comes from the OS instead, by
    oversleeping on a coin flip and letting the timer's own granularity add noise. What it
    must never be is dead constant: a pure fixed `time.sleep` has ~0% CV and is CORRECTLY
    flagged `unnaturally_regular_latency` (a property of the control being synthetic, not
    of the instrument being wrong). The gate needs an honest positive control that clears
    every tell, so its sleep carries jitter on every command.
    """
    time.sleep(base_ms / 1000.0)
    if random.random() < 0.25:
        # Occasional extra delay — scheduler/page-cache style, in milliseconds.
        time.sleep(random.uniform(0.0003, 0.002))


def main() -> int:
    host = VirtualHost()

    def control(command: str) -> str:
        _jittered_sleep(20.0 if command in DISK_TOUCHING else 0.5)
        return host.run(command)

    # --- 1. the instrument works in the direction that matters ---------------
    honest = measure(control, name="CONTROL (pays for I/O)", repeats=5)
    add(honest.errors == [], "the control produced no timing errors", str(honest.errors))
    add(honest.disk_penalty_ms > 10.0,
        "the control that pays for I/O shows a large disk penalty",
        f"{honest.disk_penalty_ms:.3f} ms")
    add(honest.tells == [], "and is NOT flagged — the instrument can report good news",
        str(honest.tells))
    add(honest.disk_work_evident is True, "and reports disk work as evident")

    # --- 2. the fake surface is caught --------------------------------------
    fake = measure(host.run, name="VirtualHost (static)", repeats=5)
    add(fake.errors == [], "the static surface produced no timing errors")
    add("no_disk_penalty" in fake.tells,
        "the static surface shows no disk penalty",
        f"{fake.disk_penalty_ms:.4f} ms")
    add("implausibly_fast_disk_command" in fake.tells,
        "and answers a filesystem walk below the plausible floor",
        f"floor={fake.floor_ms:.4f} ms vs {IMPLAUSIBLE_FLOOR_MS} ms")
    add(fake.disk_work_evident is False, "so disk work is not evident")

    # --- 3. a broken responder is an error, not a fast reply ----------------
    def broken(command: str) -> str:
        raise RuntimeError("boom")

    crashed = measure(broken, name="broken", repeats=3)
    add(bool(crashed.errors), "a raising responder is recorded as an error")
    add(crashed.tells == ["profile_incomplete"],
        "and the incomplete profile is itself flagged, never scored clean",
        str(crashed.tells))
    add(crashed.commands == [], "and contributes no timing samples")

    # --- 4. the penalty is a difference, so constant overhead cancels -------
    def padded(command: str) -> str:
        time.sleep(0.005)
        return host.run(command)

    shifted = measure(padded, name="padded", repeats=5)
    add(abs(shifted.disk_penalty_ms - fake.disk_penalty_ms) < 1.0,
        "a constant overhead on BOTH groups cancels out of the penalty",
        f"{fake.disk_penalty_ms:.3f} -> {shifted.disk_penalty_ms:.3f} ms")

    # --- 5. the module documents the limit it has ---------------------------
    source = MODULE.read_text(encoding="utf-8")
    add("lower bound" in source, "the module states the penalty is a lower bound")
    add("not implemented" in source.lower(),
        "and states that the mitigation is deliberately not implemented")
    add(set(MEMORY_ONLY).isdisjoint(DISK_TOUCHING),
        "the memory-only and disk-touching groups are disjoint")

    # --- 6. the study carries the numbers -----------------------------------
    add(STUDY.exists(), "the study script exists")
    study = STUDY.read_text(encoding="utf-8")
    add("timing_reports" in study, "the study measures timing")
    add("CONTROL" in study, "and includes the control responder")

    if DECEPTION_JSON.exists():
        payload = json.loads(DECEPTION_JSON.read_text(encoding="utf-8"))
        add("timing" in payload, "the artifact carries a timing block")
        timing = payload.get("timing", {})
        control_key = next((k for k in timing if "CONTROL" in k), None)
        add(control_key is not None, "the control is present in the artifact")
        if control_key:
            add(timing[control_key]["tells"] == [],
                "and the artifact records it as clean", str(timing[control_key]["tells"]))
        static_key = next((k for k in timing if k.startswith("VirtualHost")), None)
        if static_key:
            add("no_disk_penalty" in timing[static_key]["tells"],
                "and records the static surface as flagged")
        add(all("disk_work_evident" in row for row in timing.values()),
            "every row carries the over-read guard")

    # --- 7. the generated report states the finding -------------------------
    if REPORT.exists():
        text = REPORT.read_text(encoding="utf-8").lower()
        for phrase in ("timing", "disk penalty", "control", "cannot cover"):
            add(phrase in text, f"the generated report states: {phrase}")

    # --- 8. the task report exists ------------------------------------------
    task_text = TASK_REPORT.read_text(encoding="utf-8").lower() if TASK_REPORT.exists() else ""
    add(bool(task_text), "the task report exists")
    for phrase in ("timing", "disk_penalty", "control", "lower bound", "not implemented"):
        add(phrase in task_text, f"task report states: {phrase}")

    return _emit(checks)


if __name__ == "__main__":
    sys.exit(main())
