"""Task 4.7 / gate — verify the calibration study.

Checks that the artifact and report exist, that the invariants the study claims actually
hold in the committed numbers, and that the two things that would make the study dishonest
are absent: an ECE computed over bins that do not cover the data, and a "calibrated" arm
that is calibrated only because its confidence is constant.

Usage:
    python scripts/50_verify_task_4_7.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR, REPORTS_DIR  # noqa: E402
from gnsr.eval.calibration import (  # noqa: E402
    brier_score,
    expected_calibration_error,
    reliability_bins,
    risk_coverage,
    selective_accuracy,
)

OUT = PROCESSED_DIR / "calibration.json"
REPORT = REPORTS_DIR / "task_4_7_calibration.md"
REQUIRED_SIGNALS = {
    "granular",
    "granular_consensus",
    "semantic_technique",
    "semantic_procedure",
    "fused",
}


def _emit(checks: list[tuple[bool, str, str]]) -> int:
    width = max(len(name) for _, name, _ in checks)
    failed = 0
    for ok, name, detail in checks:
        mark = "PASS" if ok else "FAIL"
        print(f"[{mark}] {name.ljust(width)}  {detail}")
        failed += not ok
    print(f"\n{len(checks) - failed}/{len(checks)} checks passed")
    return 1 if failed else 0


def main() -> int:
    checks: list[tuple[bool, str, str]] = []

    def add(ok: bool, name: str, detail: str = "") -> None:
        checks.append((bool(ok), name, detail))

    add(OUT.exists(), "calibration artifact written", OUT.name)
    add(REPORT.exists(), "calibration report written", REPORT.name)
    if not (OUT.exists() and REPORT.exists()):
        return _emit(checks)

    payload = json.loads(OUT.read_text(encoding="utf-8"))
    signals = payload["signals"]

    add(set(signals) == REQUIRED_SIGNALS, "all five signals present",
        ", ".join(sorted(signals)))
    add(payload["observations"] == 416, "frozen TEST split used",
        f"n = {payload['observations']}")
    add(payload["label_space"] == 344, "closed vocabulary of 344 train techniques",
        f"label space = {payload['label_space']}")

    # --- the headline claims -------------------------------------------------
    poss = signals["granular"]
    cons = signals["granular_consensus"]
    sem = signals["semantic_technique"]
    fus = signals["fused"]

    add(poss["ece"] > 0.5, "max-product possibility is badly miscalibrated",
        f"ECE {poss['ece']:.3f} at mean confidence {poss['mean_confidence']:.3f}")
    add(poss["mean_confidence"] - poss["top1"] > 0.5,
        "possibility is systematically overconfident",
        f"gap {poss['mean_confidence'] - poss['top1']:+.3f}")

    add(cons["ece"] < 0.05, "consensus aggregation is well calibrated",
        f"ECE {cons['ece']:.3f}")
    add(cons["ece"] < poss["ece"] / 5,
        "consensus beats the possibility on calibration by >5x",
        f"{poss['ece'] / cons['ece']:.0f}x")
    add(cons["brier"] < poss["brier"] / 2,
        "consensus beats the possibility on Brier by >2x",
        f"{cons['brier']:.3f} vs {poss['brier']:.3f}")
    add(cons["top1"] >= poss["top1"],
        "consensus is not worse at top-1", f"{cons['top1']:.3f} vs {poss['top1']:.3f}")

    # --- the two ways a calibration study can lie. Guard both. ---------------
    bins = cons["reliability"]
    covered = sum(b["count"] for b in bins)
    add(covered == cons["n"], "reliability bins cover every observation",
        f"{covered}/{cons['n']}")

    # --- statistical separation ---------------------------------------------
    # The headline claim must be a separated difference, not a point-estimate gap. And the
    # claims the sample does NOT support must be recorded as unsupported rather than
    # quietly dropped.
    def ci(sig_name: str, stat: str) -> dict:
        return signals[sig_name]["ci95"][stat]

    def separated(a: dict, b: dict) -> bool:
        return a["hi"] < b["lo"] or b["hi"] < a["lo"]

    add(separated(ci("granular_consensus", "ece"), ci("granular", "ece")),
        "consensus vs possibility ECE intervals are DISJOINT (the headline claim)",
        f"[{ci('granular_consensus','ece')['lo']:.3f}, {ci('granular_consensus','ece')['hi']:.3f}] "
        f"vs [{ci('granular','ece')['lo']:.3f}, {ci('granular','ece')['hi']:.3f}]")
    add(separated(ci("granular_consensus", "ece"), ci("semantic_technique", "ece")),
        "consensus beats the semantic arm on ECE with disjoint intervals",
        f"[{ci('granular_consensus','ece')['hi']:.3f}] < "
        f"[{ci('semantic_technique','ece')['lo']:.3f}]")
    add(separated(ci("granular_consensus", "brier"), ci("granular", "brier")),
        "consensus vs possibility Brier intervals are DISJOINT")

    add(not separated(ci("granular_consensus", "top1"), ci("granular", "top1")),
        "top-1 difference is NOT established (intervals overlap) — claimed as such")
    add(not separated(ci("granular_consensus", "aurc"), ci("semantic_technique", "aurc")),
        "AURC difference is NOT established (intervals overlap) — claimed as such")
    add("NOT established" in REPORT.read_text(encoding="utf-8"),
        "report explicitly states which differences are unsupported")

    top_bin = bins[-1]
    bottom_bin = bins[0]
    add(top_bin["accuracy"] > 2 * bottom_bin["accuracy"],
        "consensus confidence is not degenerate (bins separate)",
        f"top bin {top_bin['accuracy']:.3f} vs bottom {bottom_bin['accuracy']:.3f}")
    add(top_bin["mean_confidence"] > bottom_bin["mean_confidence"] * 2,
        "confidence actually varies across bins",
        f"{top_bin['mean_confidence']:.3f} vs {bottom_bin['mean_confidence']:.3f}")

    # A risk-coverage curve that does not fall would mean the ranking is noise.
    curve = cons["risk_coverage"]
    add(curve[0]["accuracy"] > curve[-1]["accuracy"],
        "risk-coverage falls monotonically in spirit (selective prediction works)",
        f"@10% {curve[0]['accuracy']:.3f} -> @100% {curve[-1]['accuracy']:.3f}")

    add(fus["top1"] == max(s["top1"] for s in signals.values()),
        "fusion is the best ranker", f"top-1 {fus['top1']:.3f}")
    add(fus["aurc"] == min(s["aurc"] for s in signals.values()),
        "fusion is the best on AURC", f"AURC {fus['aurc']:.3f}")
    add(fus["ece"] > sem["ece"] - 0.05,
        "fusion inherits the semantic arm's miscalibration (documented)",
        f"fused ECE {fus['ece']:.3f} vs semantic {sem['ece']:.3f}")

    # --- the metric library itself, on constructed cases ---------------------
    add(expected_calibration_error([]) == 0.0, "ECE of empty input is 0")
    add(brier_score([], []) == 0.0, "Brier of empty input is 0")
    perfect = reliability_bins([0.0] * 5 + [1.0] * 5, [0.0] * 5 + [1.0] * 5)
    add(expected_calibration_error(perfect, 10) == 0.0,
        "a perfectly calibrated signal has ECE 0")
    bad = reliability_bins([1.0] * 10, [0.0] * 10)
    add(abs(expected_calibration_error(bad, 10) - 1.0) < 1e-9,
        "a maximally overconfident signal has ECE 1")
    _, aurc = risk_coverage([0.9, 0.8, 0.2, 0.1], [1.0, 1.0, 0.0, 0.0])
    # prefix risks are 0, 0, 1/3, 1/2 -> mean 5/24
    add(abs(aurc - 5 / 24) < 1e-9, "AURC of a perfectly ranked signal is 5/24", f"{aurc:.4f}")
    add(selective_accuracy([0.9, 0.8, 0.2, 0.1], [1.0, 1.0, 0.0, 0.0], 0.5) == 1.0,
        "selective accuracy at 50% is 1.0 for a perfectly ranked signal")

    # --- the report records the claims --------------------------------------
    text = REPORT.read_text(encoding="utf-8")
    for phrase in ("not a probability", "aggregation choice", "not degenerate",
                   "ranking differences are NOT established", "consensus",
                   "bootstrap"):
        add(phrase.lower() in text.lower(), f"report discusses: {phrase}")

    return _emit(checks)


if __name__ == "__main__":
    raise SystemExit(main())
