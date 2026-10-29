"""Run every numbered verification gate and record the matrix as one table.

The gates are this project's evidence, but until now their results lived in terminal
scrollback: 43 scripts, each printing `[verify] N/M checks passed`, and no single place that
says whether the set is green TODAY. A release candidate needs that, and so does a reader
who wants to check a claim rather than trust it.

This runs each gate in a subprocess, sequentially (not in parallel: gate 67 measures timing
against a 1.0 ms floor, and CPU contention is exactly what makes a timing gate flaky), and
writes both a JSON record and a Markdown table.

Two things it deliberately does NOT do:

* It does not hide a failure. A gate that cannot run — a missing container, a dead service —
  is recorded as `error` with the reason, never as `skip` and never as pass. The distinction
  between "verified" and "not verified" is the whole point of a gate.
* It does not claim hermeticity it has not checked. `EXTERNAL` lists the gates known to need
  a service; every other gate is asserted hermetic by construction (no network, no model),
  which is what makes `pytest` runnable in CI while the gates stay a local ritual.

Exit codes: 0 all green, 1 at least one FAILED, 2 at least one could not run.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
PROCESSED = ROOT / "data" / "processed"
REPORTS = ROOT / "reports"

# Gates whose result depends on something outside this repo. Everything else is hermetic.
EXTERNAL: dict[str, str] = {
    "06_verify_task_1_2.py": "Neo4j container (docker compose -f docker/docker-compose.neo4j.yml up -d)",
}

# A gate that dies for one of these reasons did not fail its checks -- it never reached them.
INFRA_MARKERS = (
    "Connection refused",
    "Could not connect",
    "ServiceUnavailable",
    "ClientConnectorError",
    "No such file or directory: 'data/raw",
    "ModuleNotFoundError",
)

COUNT_RE = re.compile(r"(\d+)\s*/\s*(\d+)\s+checks pass(?:ed)?")
# A gate may pass while recording a weakness it refuses to call fatal (gate 83: the local 3B
# is not fit to be the default judge). That must not be summarised as a clean pass -- a
# reader who sees "42/42 green" has to be able to see that one gate carries three.
WEAK_RE = re.compile(r"(\d+)\s+recorded weakness")
PASS_RE = re.compile(r"GATE PASSED")
FAIL_RE = re.compile(r"GATE FAILED")


def natural_key(path: Path) -> tuple:
    """87b sorts after 87 and before 88; plain string sort puts it after 89.

    Digits are zero-padded to strings rather than converted to ints: a mixed tuple raises
    TypeError the moment two names differ in shape (``87b`` vs ``88``), and the failure
    would surface as a crash in the runner instead of a wrong order.
    """
    parts = re.split(r"(\d+)", path.name)
    return tuple(p.zfill(6) if p.isdigit() else p.lower() for p in parts)


def task_label(name: str) -> str:
    stem = name.replace("_verify", "").removesuffix(".py")
    match = re.search(r"task_(\d+)_(\d+)", stem)
    if match:
        return f"{match.group(1)}.{match.group(2)}"
    return stem.replace("_", " ")


def classify(returncode: int, output: str, timed_out: bool) -> str:
    if timed_out:
        return "timeout"
    if returncode == 0:
        return "pass"
    if any(marker in output for marker in INFRA_MARKERS) and not FAIL_RE.search(output):
        return "error"
    return "fail"


def run_gate(path: Path, timeout: float) -> dict:
    started = time.perf_counter()
    timed_out = False
    try:
        proc = subprocess.run(
            [sys.executable, str(path)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env={**os.environ, "PYTHONPATH": str(ROOT / "src")},
        )
        output, code = proc.stdout + proc.stderr, proc.returncode
    except subprocess.TimeoutExpired as exc:
        output = (exc.stdout or "") + (exc.stderr or "")
        if isinstance(output, bytes):
            output = output.decode("utf-8", "replace")
        code, timed_out = 124, True

    elapsed = time.perf_counter() - started
    counts = COUNT_RE.findall(output)
    passed, total = (int(counts[-1][0]), int(counts[-1][1])) if counts else (None, None)
    weak = WEAK_RE.findall(output)
    status = classify(code, output, timed_out)

    tail = [line.strip() for line in output.strip().splitlines() if line.strip()][-3:]
    return {
        "gate": path.name,
        "task": task_label(path.name),
        "status": status,
        "exit_code": code,
        "checks_passed": passed,
        "checks_total": total,
        "recorded_weaknesses": int(weak[-1]) if weak else 0,
        "seconds": round(elapsed, 2),
        "requires": EXTERNAL.get(path.name, "hermetic"),
        "tail": tail,
    }


def render_markdown(rows: list[dict], *, suite: str) -> str:
    green = sum(1 for r in rows if r["status"] == "pass")
    failed = [r for r in rows if r["status"] == "fail"]
    errored = [r for r in rows if r["status"] in {"error", "timeout"}]
    checks = sum(r["checks_passed"] or 0 for r in rows)
    total_checks = sum(r["checks_total"] or 0 for r in rows)
    weaknesses = sum(r["recorded_weaknesses"] for r in rows)
    weak_note = (f" One gate passes while recording **{weaknesses} weakness(es)** that it "
                 "refuses to call fatal — see below." if weaknesses else "")

    lines = [
        "# Gate matrix",
        "",
        f"Generated by `scripts/93_run_all_gates.py`. **{green}/{len(rows)} gates green**, "
        f"**{checks}/{total_checks} individual checks passed**.{weak_note}",
        "",
        f"Suite at the time of this run: {suite}",
        "",
        "| gate | task | checks | time | status | requires |",
        "|---|---|---|---|---|---|",
    ]
    for row in rows:
        count = (f"{row['checks_passed']}/{row['checks_total']}"
                 if row["checks_total"] is not None else "—")
        if row["recorded_weaknesses"]:
            count += f" ({row['recorded_weaknesses']} recorded)"
        mark = {"pass": "pass", "fail": "**FAIL**", "error": "could not run",
                "timeout": "**timeout**"}[row["status"]]
        lines.append(f"| `{row['gate']}` | {row['task']} | {count} | "
                     f"{row['seconds']:.1f}s | {mark} | {row['requires']} |")

    if weaknesses:
        lines += ["", "## Passes that carry a recorded weakness", ""]
        for row in rows:
            if not row["recorded_weaknesses"]:
                continue
            lines.append(f"### `{row['gate']}` — {row['recorded_weaknesses']} recorded")
            lines.append("")
            lines.append("```")
            lines.extend(row["tail"] or ["(no output)"])
            lines.append("```")
            lines.append("")
            lines.append("A recorded weakness is a measured failure the gate refuses to "
                         "treat as fatal, so that CI pressure never becomes a reason to "
                         "lower a floor. It is still a failure and must be cited as one.")
            lines.append("")

    if failed or errored:
        lines += ["", "## Not green", ""]
        for row in failed + errored:
            lines.append(f"### `{row['gate']}` — {row['status']} (exit {row['exit_code']})")
            lines.append("")
            lines.append("```")
            lines.extend(row["tail"] or ["(no output)"])
            lines.append("```")
            lines.append("")

    hermetic = [r for r in rows if r["requires"] == "hermetic"]
    lines += [
        "",
        "## What this does and does not cover",
        "",
        f"- {len(hermetic)} of {len(rows)} gates are hermetic: no network, no model, no "
        "container. Those are reproducible from a clean checkout with the committed "
        "artifacts.",
        "- The remaining gate(s) need a service and are marked above. A gate that cannot "
        "reach its service is recorded as **could not run**, never as a pass — the "
        "distinction between *verified* and *not verified* is the point of a gate.",
        "- CI runs the pytest suite on Python 3.13 with `PYTHONPATH=src`. CI does **not** "
        "run this matrix: several gates would need a container, and a green CI badge that "
        "silently skipped them would be worse than no badge.",
    ]
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--timeout", type=float, default=900.0, help="per-gate seconds")
    parser.add_argument("--only", nargs="*", default=None, help="substring filter")
    parser.add_argument("--suite", default="see `pytest -q` output", help="suite summary line")
    args = parser.parse_args()

    gates = sorted(SCRIPTS.glob("*_verify*.py"), key=natural_key)
    if args.only:
        gates = [g for g in gates if any(token in g.name for token in args.only)]
    if not gates:
        print("no gates matched")
        return 2

    rows: list[dict] = []
    for index, gate in enumerate(gates, start=1):
        row = run_gate(gate, args.timeout)
        rows.append(row)
        count = (f"{row['checks_passed']}/{row['checks_total']}"
                 if row["checks_total"] is not None else "?")
        print(f"[{index:2d}/{len(gates)}] {gate.name:44s} {row['status']:6s} "
              f"{count:>8s} {row['seconds']:7.2f}s", flush=True)

    PROCESSED.mkdir(parents=True, exist_ok=True)
    (PROCESSED / "gate_matrix.json").write_text(
        json.dumps({"gates": rows, "suite": args.suite}, indent=2) + "\n", encoding="utf-8")
    REPORTS.mkdir(parents=True, exist_ok=True)
    (REPORTS / "gate_matrix.md").write_text(
        render_markdown(rows, suite=args.suite), encoding="utf-8")

    failed = [r for r in rows if r["status"] == "fail"]
    broken = [r for r in rows if r["status"] in {"error", "timeout"}]
    green = len(rows) - len(failed) - len(broken)
    print(f"\n{green}/{len(rows)} gates green, {len(failed)} failed, {len(broken)} could not run")
    print("wrote data/processed/gate_matrix.json and reports/gate_matrix.md")
    if failed:
        return 1
    return 2 if broken else 0


if __name__ == "__main__":
    raise SystemExit(main())
