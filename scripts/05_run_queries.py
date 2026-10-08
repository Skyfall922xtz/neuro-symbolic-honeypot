"""Task 1.2 CLI — run the named Cypher queries and print results.

Usage:
    python scripts/05_run_queries.py                 # run all
    python scripts/05_run_queries.py techniques_in_tactic tactic=execution
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.kg.build_graph import get_driver  # noqa: E402
from gnsr.kg.queries import QUERIES, run_named  # noqa: E402


def _print(name: str, rows: list[dict]) -> None:
    spec = QUERIES[name]
    print(f"\n=== {name} ===")
    print(f"    {spec['desc']}")
    print(f"    params: {spec['params']}")
    if not rows:
        print("    (no rows)")
        return
    cols = list(rows[0].keys())
    print("    " + " | ".join(cols))
    for r in rows[:12]:
        print("    " + " | ".join(str(r.get(c)) for c in cols))
    if len(rows) > 12:
        print(f"    ... {len(rows) - 12} more")


def main() -> int:
    args = sys.argv[1:]
    driver = get_driver()
    try:
        if args:
            name = args[0]
            overrides = dict(a.split("=", 1) for a in args[1:])
            _print(name, run_named(driver, name, **overrides))
        else:
            for name in QUERIES:
                _print(name, run_named(driver, name))
    finally:
        driver.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
