"""Task 1.1 / Steps 2-3 CLI — parse the pinned bundle and write artifacts.

Usage:
    python scripts/02_parse_attack.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.kg.artifacts import write_artifacts  # noqa: E402
from gnsr.kg.parse_attack import parse_default_bundle  # noqa: E402


def main() -> int:
    parsed = parse_default_bundle()
    c = parsed["counts"]
    print("[parse] key counts:")
    for k in (
        "spec_version",
        "objects_total",
        "techniques_active",
        "techniques_top_level_active",
        "subtechniques_active",
        "tactics",
        "mitigations_active",
        "edge_technique_tactic",
        "edge_technique_mitigation",
        "edge_software_technique",
        "edge_subtechnique_of",
    ):
        print(f"    {k}: {c[k]:,}" if isinstance(c[k], int) else f"    {k}: {c[k]}")

    paths = write_artifacts(parsed)
    print("[parse] wrote:")
    for k, v in paths.items():
        print(f"    {k}: {v}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
