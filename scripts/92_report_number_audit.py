#!/usr/bin/env python
"""Task 4.24 — report number audit.

Every figure in the final report must resolve to a key in a processed artifact.
The report carries invisible citation markers next to each number:

    top-1 containment of 0.231<!--m:ablation>full_corpus>S>closed>top1-->

The HTML comment is stripped by any renderer, so the PDF shows only the number.
This script resolves each marker against ``data/processed/*.json`` and fails if a
marker does not resolve, or if the printed value disagrees with the artifact.

Why this exists: the 6,750 -> 579 dataset-size error lived in three documents for
two weeks, and four numbers in the SOP table had no provenance at all. A report is
the artifact other people cite. It cannot be written from memory.

Usage:
    python scripts/92_report_number_audit.py                 # audit the default report
    python scripts/92_report_number_audit.py --report X.md
    python scripts/92_report_number_audit.py --fail-on-unmarked

Exit codes: 0 all markers resolve and agree, 1 at least one failure.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROCESSED = ROOT / "data" / "processed"
DEFAULT_REPORT = ROOT / "reports" / "final_report.md"

# printed-number, then the marker comment. The path is non-greedy up to the
# closing "-->" so it may contain ">" as its own segment separator.
MARKER_RE = re.compile(r"(?P<num>-?\d+(?:\.\d+)?)(?:[^\S\n]*%)?<!--\s*m:(?P<path>.+?)-->")
COMMENT_RE = re.compile(r"<!--.*?-->", re.S)
# numbers in prose, used only for the unmarked-number warning
DECIMAL_RE = re.compile(r"(?<![\w.])-?\d+\.\d{2,}(?![\w.])")
# an explicit exemption: a number that is not a metric (a version, a task id, a
# threshold). Exemptions are counted and listed, never silently dropped.
EXEMPT_RE = re.compile(r"<!--\s*nom:\s*(?P<reason>[^>]+?)-->")


def load_corpus() -> dict[str, object]:
    """Every processed artifact, keyed by filename stem."""
    corpus: dict[str, object] = {}
    for path in sorted(PROCESSED.glob("*.json")):
        try:
            corpus[path.stem] = json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001 - a broken artifact is a finding, not a crash
            print(f"  ! could not parse {path.name}: {exc}", file=sys.stderr)
    return corpus


def resolve(corpus: dict[str, object], path: str) -> tuple[bool, object, str]:
    """Resolve ``a>b>c`` through nested dicts and list indices."""
    parts = [p.strip() for p in path.split(">")]
    node: object = corpus
    walked: list[str] = []
    for part in parts:
        if isinstance(node, dict):
            if part not in node:
                # tolerate numeric-string keys ("1", "10") and vice versa
                alt = None
                for k in node:
                    if str(k) == part:
                        alt = k
                        break
                if alt is None:
                    return False, None, f"missing key {part!r} under {'.'.join(walked) or '<root>'}"
                node = node[alt]
                walked.append(str(alt))
            else:
                node = node[part]
                walked.append(part)
        elif isinstance(node, list):
            try:
                node = node[int(part)]
            except (ValueError, IndexError):
                return False, None, f"bad list index {part!r} under {'.'.join(walked)}"
            walked.append(part)
        else:
            return False, None, f"cannot descend into {type(node).__name__} at {'.'.join(walked)}"
    return True, node, ".".join(walked)


def agrees(printed: float, actual: float) -> bool:
    """True if ``printed`` is a legitimate rendering of ``actual``.

    Accepts the raw value, a percentage, and integer or fixed-decimal roundings of
    either, because the same quantity may be quoted as 0.8045, 80.4 or 80.
    """
    candidates = [actual, actual * 100.0]
    for base in (actual, actual * 100.0):
        candidates.append(float(round(base)))
    tol = max(abs(actual) * 1e-9, 1e-9)
    for cand in candidates:
        # rounding tolerance derived from how many decimals were printed
        decimals = len(str(printed).split(".")[1]) if "." in str(printed) else 0
        slack = 0.5 * (10 ** -decimals) + tol
        if abs(printed - cand) <= slack:
            return True
    return False


def audit(report: Path, fail_on_unmarked: bool) -> int:
    if not report.exists():
        print(f"FAIL: report not found: {report}")
        return 1

    text = report.read_text(encoding="utf-8")
    corpus = load_corpus()
    print(f"corpus: {len(corpus)} artifacts from {PROCESSED.name}/")

    failures: list[str] = []
    checked = 0
    used_paths: set[str] = set()

    for match in MARKER_RE.finditer(text):
        printed = float(match.group("num"))
        path = match.group("path").strip()
        checked += 1
        ok, actual, where = resolve(corpus, path)
        if not ok:
            failures.append(f"UNRESOLVED  {printed:g}  <- {path}  ({where})")
            continue
        if isinstance(actual, bool) or not isinstance(actual, (int, float)):
            failures.append(f"NOT-A-NUMBER {printed:g}  <- {path}  (got {type(actual).__name__})")
            continue
        used_paths.add(path)
        if not agrees(printed, float(actual)):
            failures.append(f"MISMATCH    printed {printed:g}  but {path} = {actual:g}")

    # numbers in prose with no marker at all. Replace each marked figure with a
    # sentinel FIRST, so stripping the comment cannot resurrect the number. An
    # exemption carries its number with it, for the same reason, and may be
    # written after a percent sign.
    prose = re.sub(r"-?\d+(?:\.\d+)?%?<!--\s*nom:[^>]*?-->", "NUM", text)
    exempted = len(EXEMPT_RE.findall(text))
    prose = MARKER_RE.sub("NUM", prose)
    prose = COMMENT_RE.sub("", prose)
    # identifiers in code spans are not prose metrics (branch names, paths, commands)
    prose = re.sub(r"`[^`\n]*`", "CODE", prose)
    unmarked = [m.group(0) for m in DECIMAL_RE.finditer(prose)]

    print(f"markers: {checked} checked, {len(used_paths)} distinct artifact paths")
    print(f"exempted (non-metric, justified): {exempted}")
    print(f"unmarked decimals in prose: {len(unmarked)}")

    if unmarked:
        print("\nunmarked (no provenance marker):")
        for value in unmarked[:40]:
            print(f"  {value}")
        if len(unmarked) > 40:
            print(f"  ... and {len(unmarked) - 40} more")

    if failures:
        print(f"\n{len(failures)} FAILURE(S):")
        for line in failures:
            print(f"  {line}")

    payload = {
        "task": "4.24",
        "report": str(report.relative_to(ROOT)) if report.is_relative_to(ROOT) else str(report),
        "corpus_artifacts": len(corpus),
        "markers_checked": checked,
        "distinct_paths": len(used_paths),
        "exempted_non_metric": exempted,
        "failures": failures,
        "unmarked_decimals": unmarked,
        "status": "pass" if not failures and not (fail_on_unmarked and unmarked) else "fail",
    }
    out = PROCESSED / "report_number_audit.json"
    out.write_text(json.dumps(payload, indent=1), encoding="utf-8")

    if failures:
        print(f"\nVERDICT: FAIL — {len(failures)} marker(s) do not resolve or do not agree")
        return 1
    if fail_on_unmarked and unmarked:
        print(f"\nVERDICT: FAIL — {len(unmarked)} decimal(s) in prose carry no provenance marker")
        return 1
    print(f"\nVERDICT: PASS — {checked}/{checked} markers resolve and agree")
    print(f"wrote {out.relative_to(ROOT)}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--report", type=Path, default=DEFAULT_REPORT)
    ap.add_argument("--fail-on-unmarked", action="store_true",
                    help="also fail when a decimal in prose has no marker (strict)")
    args = ap.parse_args()
    return audit(args.report, args.fail_on_unmarked)


if __name__ == "__main__":
    sys.exit(main())
