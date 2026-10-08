"""Task 1.1 / Step 1 CLI — fetch the pinned MITRE ATT&CK STIX bundle.

Usage:
    python scripts/01_fetch_attack.py [--force]
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.kg.fetch_attack import fetch_bundle  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--force", action="store_true", help="re-download even if cached")
    args = ap.parse_args()
    path = fetch_bundle(force=args.force)
    print(f"OK: {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
