"""Task 3.1 CLI — parse a session log and show the derived observations.

Usage:
    python scripts/22_log_parser_demo.py [path/to/session.jsonl]
"""

from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROJECT_ROOT, REPORTS_DIR  # noqa: E402
from gnsr.granular.behavior_table import CONDITION_ATTRS  # noqa: E402
from gnsr.reasoning.log_parser import (  # noqa: E402
    parse_jsonl,
    session_features,
)

DEFAULT = PROJECT_ROOT / "tests" / "fixtures" / "sample_session.jsonl"
REPORT = REPORTS_DIR / "task_3_1_report.md"


def main() -> int:
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT
    if not path.exists():
        print(f"[log] missing {path}")
        return 2

    sessions = parse_jsonl(path)
    print(f"[log] parsed {len(sessions)} session(s) from {path.name}")
    for s in sessions:
        feats = session_features(s)
        print(f"\n  session {s.session_id} ({s.src_ip}) — {len(s)} commands")
        print(f"    families : {feats['distinct_families']}")
        print(f"    elevation: {feats['any_elevation']}  network: {feats['any_network']}  path: {feats['any_path']}")
        for o in s.observations:
            a = o.attributes()
            print(f"    [{o.index}] {o.command[:52]:<52} -> "
                  f"{a['binary_family']:<16} net={a['has_network']} "
                  f"path={a['has_path']} elev={a['elevation_required']}")
    print(f"\n[log] condition attributes: {', '.join(CONDITION_ATTRS)}")

    REPORT.parent.mkdir(parents=True, exist_ok=True)
    REPORT.write_text(_render(path, sessions), encoding="utf-8")
    print(f"[log] wrote: {REPORT}")
    return 0


def _render(path: Path, sessions) -> str:
    blocks = []
    for s in sessions:
        f = session_features(s)
        rows = "\n".join(
            f"| {o.index} | `{o.command}` | {o.attributes()['binary_family']} | "
            f"{o.attributes()['has_network']} | {o.attributes()['has_path']} | "
            f"{o.attributes()['elevation_required']} |"
            for o in s.observations
        )
        blocks.append(
            f"### `{s.session_id}` ({s.src_ip}) — {len(s)} commands\n\n"
            f"Families seen: {', '.join(f['distinct_families'])} · "
            f"network={f['any_network']} · path={f['any_path']} · elevation={f['any_elevation']}\n\n"
            f"| # | command | family | network | path | elevation |\n|---|---|---|---|---|---|\n{rows}\n"
        )
    total = sum(len(s) for s in sessions)
    return f"""# Task 3.1 — Honeypot Log Parser

Generated: {datetime.now(timezone.utc).isoformat()}
Source: `{path.name}` · sessions {len(sessions)} · observations {total}

## What this does

Parses JSONL honeypot sessions into `Observation` records, and converts every command
into the **same 9 coarsened condition attributes** the Phase 2 decision table uses. That
reuse is the point: the granular layer must see live traffic in exactly the representation
it was analysed on, or the granules mean nothing.

Input format (one session per line):

```
{{"session_id": "...", "src_ip": "...", "platform": "linux", "executor": "sh",
  "events": [{{"ts": "...", "command": "...", "user": "...", "cwd": "..."}}]}}
```

Cowrie's native format is deliberately NOT parsed here — that is a thin adapter away, and
keeping the core format explicit makes the parser testable without a honeypot.
`session_from_technique()` builds synthetic sessions from the Atomic Red Team dataset so
Phase 3 and the Phase 4 replay harness can run before any honeypot exists.

## Parsed sessions

{chr(10).join(blocks)}
## Condition attributes produced

{', '.join(f'`{a}`' for a in CONDITION_ATTRS)}

## Note on representation consistency (a bug this task caught)

The decision table is stored as CSV, so its attributes are **strings** (`"False"`), while
live observations are built in memory from Python **bools** (`False`). Unnormalised, the
indiscernibility key of a live observation never matched any granule, so every lookup
silently returned zero candidates. `to_decision_row` now normalises booleans to the CSV
string form, and `_is_true()` is used wherever attributes are aggregated — a non-empty
string like `"False"` is truthy in Python, which made `any(...)` report `True` for
everything.
"""


if __name__ == "__main__":
    raise SystemExit(main())
