"""Task 1.2 CLI — load the parsed ATT&CK data into Neo4j.

Prereq: the Neo4j container must be up:
    docker compose -f docker/docker-compose.neo4j.yml up -d

Usage:
    python scripts/04_load_graph.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.kg.build_graph import NEO4J_URI, load_default  # noqa: E402


def main() -> int:
    print(f"[load] connecting to {NEO4J_URI}")
    result = load_default()
    print("[load] nodes written:", result["nodes_written"])
    print("[load] edges written:", result["edges_written"])
    print("[load] graph stats:")
    for k, v in result["stats"]["nodes"].items():
        print(f"    (:{k}) = {v:,}")
    for k, v in result["stats"]["relationships"].items():
        print(f"    [:{k}] = {v:,}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
