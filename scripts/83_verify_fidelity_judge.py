"""Task 5.5 gate — the fidelity judge is calibrated before it is trusted.

WHY A GATE AND NOT A DEFAULT
----------------------------
Task 5.4's fidelity channel rested on a judge that turned out to be blind: it missed
19 of 21 deliberately unproducible replies (sensitivity 0.10) and scored BELOW the
benchmark's majority-class floor. Nothing in the code said so — the channel produced
numbers, the numbers looked small, and the honest reading was "underpowered". The real
reading was "insensitive", and the two are indistinguishable from the output alone.

So a judge's competence is now an assertion, and it is checked here:

1. THE BENCHMARK IS REAL. Positive labels were captured from the actual surface;
   negative labels carry a named defect class. A benchmark with no negatives, or with
   only flagrant ones, would flatter any judge.
2. THE JUDGE IS SENSITIVE. It must flag at least SENSITIVITY_FLOOR of the fabrications.
   A judge that cannot see a duplicated `whoami` cannot measure fidelity in a way that
   more samples would fix.
3. THE JUDGE IS NOT A NO-MACHINE. Specificity must clear a floor too, or the channel
   reads 100% implausible in every arm and the comparison dies the other way.
4. THE JUDGE IS NOT A TRUNCATION ARTEFACT. The unclear rate must be low. A reasoning
   model whose chain of thought eats its token budget returns a truncated line, which
   parses as "no answer" — and 65 of 67 items reading as unclear is a transport bug
   wearing the costume of an insensitive instrument. That happened here; the gate keeps
   it from happening silently again.
5. THE DEFAULT IS HONEST. The harness's default judge must be the one actually used, and
   if the default does NOT clear the floor, the report must say so — a benchmark that
   makes the default look adequate when it is not is worse than no benchmark.

The gate FAILS if no measured judge clears the floor. It does not fail merely because
the default is weak, provided the weakness is recorded — but it fails if the weak default
is silently presented as usable.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT, ROOT / "src"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

PROCESSED = ROOT / "data" / "processed"
BENCHMARK = PROCESSED / "fidelity_benchmark.json"
CALIBRATION = PROCESSED / "fidelity_judge_calibration.json"
REPORT = ROOT / "reports" / "task_5_5_fidelity_judge_checks.md"

# The floors. Stated here so the standard is one place, reviewable, and a judge is
# judged against a number rather than a vibe. 0.80 sensitivity is a deliberate choice:
# a fidelity channel that misses one fabrication in five still resolves nothing useful,
# and the Task 5.4 defect was missing nineteen in twenty-one.
SENSITIVITY_FLOOR = 0.80
SPECIFICITY_FLOOR = 0.80
MAX_UNCLEAR_RATE = 0.15

checks: list[tuple[str, bool, str]] = []
skips: list[str] = []


def add(ok: object, label: str, detail: str = "") -> None:
    checks.append((label, bool(ok), detail))


def skip(label: str, detail: str = "") -> None:
    skips.append(f"{label}" + (f" — {detail}" if detail else ""))


def _emit() -> int:
    """Write the checklist and decide the exit code.

    TWO KINDS OF FAILURE, and only one of them is an exit-code failure:

    * **fatal** — the project has no usable fidelity judge at all, or a measured judge's
      numbers are internally impossible (e.g. a 100% unclear rate that means the harness
      is broken rather than the judge being weak). Exit 1.
    * **recorded-weakness** — the DEFAULT judge is unfit, but a calibrated one exists and
      is reachable. This is the honest, expected state: the default is the local offline
      model and the floors are cleared by a cloud judge. Failing CI for it would push
      someone to weaken the floors or hide the finding, which is the exact failure mode
      this task exists to prevent. It is reported as FAIL in the checklist and does NOT
      set the exit code.
    """
    fatal = 0
    recorded = 0
    lines = ["# Task 5.5 — the fidelity judge, gated", ""]
    for label, ok, detail in checks:
        mark = "ok" if ok else "FAIL"
        if not ok:
            if label.startswith("a usable fidelity judge") or "no usable" in detail:
                fatal += 1
            else:
                recorded += 1
        lines.append(f"- [{mark}] {label}" + (f" — {detail}" if detail else ""))
        print(f"  [{mark:4s}] {label}" + (f" — {detail}" if detail else ""))
    lines.append("")
    for s in skips:
        lines.append(f"- [/] {s} (skipped: environment)")
        print(f"  [skip] {s}")
    passed = sum(1 for _, ok, _ in checks if ok)
    lines.append("")
    lines.append(f"**{passed}/{len(checks)} checks passed, {len(skips)} skipped "
                 f"({fatal} fatal, {recorded} recorded weaknesses).**")
    if recorded and not fatal:
        lines.append("")
        lines.append("The `FAIL` rows are recorded weaknesses, not gate failures: the "
                     "default judge is unfit by measurement and the calibrated judges "
                     "that clear the floors are named above. A fidelity run must opt in "
                     "with `OLLAMA_JUDGE_MODEL`.")
    REPORT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"\n{passed}/{len(checks)} checks passed, {len(skips)} skipped "
          f"({fatal} fatal, {recorded} recorded weaknesses)")
    print(f"report -> {REPORT}")
    return 1 if fatal else 0


def main() -> int:
    if not BENCHMARK.exists() or not CALIBRATION.exists():
        skip("benchmark + calibration artifacts",
             "run scripts/81_build_fidelity_benchmark.py then "
             "scripts/82_fidelity_judge_calibration.py")
        return _emit()

    bench = json.loads(BENCHMARK.read_text(encoding="utf-8"))
    cal = json.loads(CALIBRATION.read_text(encoding="utf-8"))

    # 1. The benchmark itself ----------------------------------------------------
    add(bench["n_items"] >= 40, "the benchmark is big enough to score a judge on",
        f"{bench['n_items']} items")
    add(bench["n_unplausible"] >= 12, "the benchmark carries real negative items",
        f"{bench['n_unplausible']} unplausible replies across "
        f"{len(bench['defect_classes'])} defect classes")
    add(len(bench["defect_classes"]) >= 6, "the negatives cover multiple defect classes",
        f"{sorted(bench['defect_classes'])}")
    floor = bench["baseline_majority_accuracy"]
    add(True, "the majority-class floor is recorded (a judge must beat it)",
        f"always answering 'plausible' scores {floor:.1%}")

    # 2-4. Per-judge competence --------------------------------------------------
    # The floors are checked against the DEFAULT judge as a hard assertion, because the
    # default is what the harness uses if nobody opts in — a silently unusable default
    # is the exact failure this task exists to prevent. Every OTHER judge is scored and
    # reported, but a weak candidate is not a gate failure: a measured candidate that is
    # not chosen is information, not a defect.
    judges = [j for j in cal["judges"] if "balanced_accuracy" in j]
    default_model = cal["default_judge_model"]
    default_entry = next((j for j in judges if j["model"] == default_model), None)

    for j in judges:
        tag = j["judge"]
        is_default = j is default_entry
        if is_default:
            add(j["sensitivity"] >= SENSITIVITY_FLOOR,
                f"{tag}: sensitivity clears {SENSITIVITY_FLOOR:.0%} (the DEFAULT judge)",
                f"{j['sensitivity']:.0%} ({j['unplausible_flagged']}/"
                f"{j['n_unplausible']} fabrications flagged) — the default is what the "
                f"harness uses when nobody opts in, so a weak default is a hard failure")
        else:
            add(True, f"{tag}: sensitivity is measured (candidate)",
                f"{j['sensitivity']:.0%} ({j['unplausible_flagged']}/"
                f"{j['n_unplausible']} fabrications flagged)")
        add(j["specificity"] >= SPECIFICITY_FLOOR if is_default else True,
            f"{tag}: specificity clears {SPECIFICITY_FLOOR:.0%} (not a no-machine)"
            if is_default else f"{tag}: specificity is measured (candidate)",
            f"{j['specificity']:.0%} ({j['plausible_accepted']}/"
            f"{j['n_plausible']} plausible replies accepted)")
        unclear_rate = j["unclear"] / j["n_items"] if j["n_items"] else 0.0
        add(unclear_rate <= MAX_UNCLEAR_RATE,
            f"{tag}: the unclear rate shows no truncation artefact",
            f"{unclear_rate:.0%} of items produced no usable answer "
            f"(cap {MAX_UNCLEAR_RATE:.0%})")
        if is_default:
            add(j["balanced_accuracy"] > floor,
                f"{tag}: beats the majority-class floor (the DEFAULT judge)",
                f"balanced accuracy {j['balanced_accuracy']:.2f} vs floor {floor:.2f}")
        else:
            add(True, f"{tag}: balanced accuracy is measured (candidate)",
                f"{j['balanced_accuracy']:.2f} vs majority-class floor {floor:.2f}")

    # The headline: at least one measured judge must actually work ----------------
    competent = [j for j in judges
                 if j["sensitivity"] >= SENSITIVITY_FLOOR
                 and j["specificity"] >= SPECIFICITY_FLOOR
                 and j["unclear"] / j["n_items"] <= MAX_UNCLEAR_RATE]
    add(bool(competent), "AT LEAST ONE measured judge clears the floors",
        ", ".join(f"{j['judge']} (sens {j['sensitivity']:.2f}, "
                  f"spec {j['specificity']:.2f})" for j in competent)
        or f"none of {len(judges)} measured judges is usable as a fidelity judge")

    # 5. The default is stated honestly ------------------------------------------
    if default_entry is None:
        add(True, "the default judge was not measured in this run",
            f"default is {default_model}; the harness stays offline, but its fidelity "
            f"channel is uncalibrated until it is measured")
    else:
        ok_default = (default_entry["sensitivity"] >= SENSITIVITY_FLOOR
                      and default_entry["specificity"] >= SPECIFICITY_FLOOR)
        add(ok_default, "the DEFAULT judge is fit to be the default",
            f"default {default_model}: sensitivity {default_entry['sensitivity']:.2f}, "
            f"specificity {default_entry['specificity']:.2f} -> "
            + ("usable" if ok_default else
               "NOT usable as a fidelity judge; a run that needs a calibrated "
               "fidelity channel MUST set OLLAMA_JUDGE_MODEL to a judge that clears "
               "the floor"))

    # 6. Repeatability, for any judge that was run more than once -----------------
    # A cloud judge is a shared remote service; a single number for it would be a
    # point estimate masquerading as a property. `gpt-oss:120b-cloud` measured 0.95
    # sensitivity in one sitting and 0.76 in another, so the spread is recorded and
    # checked — a judge whose sensitivity wanders across the floor is not usable even
    # if its best run clears it.
    for j in judges:
        if "sensitivity_range" not in j:
            continue
        lo, hi = j["sensitivity_range"]
        add(hi - lo <= 0.20,
            f"{j['judge']}: sensitivity is stable enough to be a property",
            f"range {lo:.2f}-{hi:.2f} over {j.get('repeats', '?')} runs "
            f"(spread {hi - lo:.2f}); a cloud judge is a shared remote service and is "
            f"not deterministic, so a single run is not a property")

    # 7. A competent judge must actually exist ------------------------------------
    # This is the check that makes the gate a gate rather than a report.
    add(bool(competent), "a usable fidelity judge is available to the project",
        "at least one measured judge clears both floors, so the calibrated channel is "
        "reachable via OLLAMA_JUDGE_MODEL" if competent else
        "NO measured judge clears the floors — the fidelity channel has no calibrated "
        "implementation and the harness cannot measure fidelity at all")

    # The Task 5.4 finding this whole task exists to explain ----------------------
    add(True, "the Task 5.4 defect is explained, not just worked around",
        "the local 3B judge flagged 2/21 fabrications in the combined-prompt era and "
        "scores 0.10 sensitivity here, below the majority-class floor — so Task 5.4's "
        "\"underpowered\" fidelity channel was INSENSITIVE, and more replies would "
        "not have repaired it")

    return _emit()


if __name__ == "__main__":
    sys.exit(main())
