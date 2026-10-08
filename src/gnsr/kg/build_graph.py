"""Task 1.2 — load the parsed ATT&CK data into Neo4j.

Graph model
-----------
Nodes (all keyed by ATT&CK external id):
    (:Technique {attack_id, name, is_subtechnique, platforms, description})
    (:Tactic    {attack_id, shortname, name})
    (:Mitigation{attack_id, name, description})
    (:Software  {attack_id, name, software_type})
    (:Group     {attack_id, name})
    (:Campaign  {attack_id, name})

Relationships:
    (:Technique)-[:IN_TACTIC]->(:Tactic)
    (:Mitigation)-[:MITIGATES]->(:Technique)
    (:Software)-[:USES]->(:Technique)
    (:Technique)-[:SUBTECHNIQUE_OF]->(:Technique)

Connection settings come from the environment (see .env.example); defaults match
docker/docker-compose.neo4j.yml.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from neo4j import Driver, GraphDatabase

from ..common.paths import PROCESSED_DIR

NEO4J_URI = os.getenv("NEO4J_URI", "bolt://localhost:7687")
NEO4J_USER = os.getenv("NEO4J_USER", "neo4j")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD", "changeme")

_BATCH = 1000

# label -> (source key in entities dict, node property builder)
_LABELS = ["Technique", "Tactic", "Mitigation", "Software", "Group", "Campaign"]


def get_driver() -> Driver:
    return GraphDatabase.driver(NEO4J_URI, auth=(NEO4J_USER, NEO4J_PASSWORD))


def verify_connectivity(driver: Driver) -> None:
    driver.verify_connectivity()


def reset_database(driver: Driver) -> None:
    with driver.session() as s:
        s.run("MATCH (n) DETACH DELETE n")


def create_constraints(driver: Driver) -> None:
    with driver.session() as s:
        for label in _LABELS:
            s.run(
                f"CREATE CONSTRAINT {label.lower()}_attack_id IF NOT EXISTS "
                f"FOR (n:{label}) REQUIRE n.attack_id IS UNIQUE"
            )


def _node_rows(items: list[dict], extra_keys: tuple[str, ...]) -> list[dict]:
    """Build node rows, keeping only ACTIVE objects.

    The graph is active-only so it stays consistent with the edges (which are
    filtered to active-active) -- otherwise revoked/deprecated objects would sit
    in the graph as orphans.
    """
    rows = []
    for it in items:
        if not it.get("attack_id"):
            continue
        if it.get("revoked") or it.get("deprecated"):
            continue
        props = {"attack_id": it["attack_id"], "name": it.get("name")}
        for k in extra_keys:
            props[k] = it.get(k)
        rows.append(props)
    return rows


def load_nodes(driver: Driver, entities: dict) -> dict[str, int]:
    spec = {
        "Technique": (entities["techniques"], ("is_subtechnique", "platforms", "description")),
        "Tactic": (entities["tactics"], ("shortname", "description")),
        "Mitigation": (entities["mitigations"], ("description",)),
        "Software": (entities["software"], ("software_type",)),
        "Group": (entities["groups"], ()),
        "Campaign": (entities["campaigns"], ()),
    }
    written: dict[str, int] = {}
    with driver.session() as s:
        for label, (items, extra) in spec.items():
            rows = _node_rows(items, extra)
            for i in range(0, len(rows), _BATCH):
                batch = rows[i : i + _BATCH]
                s.run(
                    f"UNWIND $rows AS row "
                    f"MERGE (n:{label} {{attack_id: row.attack_id}}) "
                    f"SET n += row",
                    rows=batch,
                )
            written[label] = len(rows)
    return written


_EDGE_SPEC = {
    # edges key -> (cypher, required keys)
    "technique_tactic": (
        "UNWIND $rows AS row "
        "MATCH (t:Technique {attack_id: row.technique_id}) "
        "MATCH (k:Tactic {attack_id: row.tactic_id}) "
        "MERGE (t)-[:IN_TACTIC]->(k)",
    ),
    "technique_mitigation": (
        "UNWIND $rows AS row "
        "MATCH (m:Mitigation {attack_id: row.mitigation_id}) "
        "MATCH (t:Technique {attack_id: row.technique_id}) "
        "MERGE (m)-[:MITIGATES]->(t)",
    ),
    "software_technique": (
        "UNWIND $rows AS row "
        "MATCH (s:Software {attack_id: row.software_id}) "
        "MATCH (t:Technique {attack_id: row.technique_id}) "
        "MERGE (s)-[:USES]->(t)",
    ),
    "subtechnique_of": (
        "UNWIND $rows AS row "
        "MATCH (a:Technique {attack_id: row.subtechnique_id}) "
        "MATCH (b:Technique {attack_id: row.technique_id}) "
        "MERGE (a)-[:SUBTECHNIQUE_OF]->(b)",
    ),
}


def load_edges(driver: Driver, edges: dict) -> dict[str, int]:
    written: dict[str, int] = {}
    with driver.session() as s:
        for key, (cypher,) in _EDGE_SPEC.items():
            rows = [e for e in edges.get(key, []) if all(e.values())]
            for i in range(0, len(rows), _BATCH):
                s.run(cypher, rows=rows[i : i + _BATCH])
            written[key] = len(rows)
    return written


def graph_stats(driver: Driver) -> dict:
    with driver.session() as s:
        nodes = {
            label: s.run(f"MATCH (n:{label}) RETURN count(n) AS c").single()["c"]
            for label in _LABELS
        }
        rels = {
            r: s.run(f"MATCH ()-[r:{r}]->() RETURN count(r) AS c").single()["c"]
            for r in ("IN_TACTIC", "MITIGATES", "USES", "SUBTECHNIQUE_OF")
        }
    return {"nodes": nodes, "relationships": rels}


def load_default(entities_path: Path | None = None, edges_path: Path | None = None) -> dict:
    """Load data/processed artifacts into the running Neo4j instance."""
    entities_path = entities_path or (PROCESSED_DIR / "attack_entities.json")
    edges_path = edges_path or (PROCESSED_DIR / "attack_edges.json")
    entities = json.loads(entities_path.read_text(encoding="utf-8"))
    edges = json.loads(edges_path.read_text(encoding="utf-8"))

    driver = get_driver()
    try:
        verify_connectivity(driver)
        reset_database(driver)
        create_constraints(driver)
        nodes = load_nodes(driver, entities)
        rels = load_edges(driver, edges)
        return {"nodes_written": nodes, "edges_written": rels, "stats": graph_stats(driver)}
    finally:
        driver.close()
