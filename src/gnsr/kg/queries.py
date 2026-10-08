"""Task 1.2 — Cypher queries over the ATT&CK knowledge graph.

These answer the kind of symbolic questions the reasoning engine (Phase 3) will
need: "what techniques belong to privilege escalation", "what mitigates credential
dumping", "what software uses technique X", and so on.

Each query is a (cypher, params) pair. Use `run_named(driver, name, **params)`.
"""

from __future__ import annotations

from neo4j import Driver

QUERIES: dict[str, dict] = {
    # --- tactic / technique navigation ------------------------------------
    "techniques_in_tactic": {
        "cypher": """
            MATCH (t:Technique)-[:IN_TACTIC]->(k:Tactic {shortname: $tactic})
            WHERE t.is_subtechnique = false
            RETURN t.attack_id AS technique, t.name AS name
            ORDER BY t.attack_id
        """,
        "params": {"tactic": "privilege-escalation"},
        "desc": "Top-level techniques belonging to a tactic (scope example: privilege escalation).",
    },
    "techniques_for_tactic_with_mitigations": {
        "cypher": """
            MATCH (t:Technique)-[:IN_TACTIC]->(k:Tactic {shortname: $tactic})
            WHERE t.is_subtechnique = false
            OPTIONAL MATCH (m:Mitigation)-[:MITIGATES]->(t)
            RETURN t.attack_id AS technique, t.name AS name,
                   count(m) AS mitigation_count,
                   collect(m.attack_id)[0..3] AS sample_mitigations
            ORDER BY mitigation_count DESC, t.attack_id
        """,
        "params": {"tactic": "credential-access"},
        "desc": "Techniques in a tactic with how many mitigations exist (scope example: credential dumping).",
    },
    # --- mitigation lookup -------------------------------------------------
    "mitigations_for_technique": {
        "cypher": """
            MATCH (m:Mitigation)-[:MITIGATES]->(t:Technique {attack_id: $technique})
            RETURN m.attack_id AS mitigation, m.name AS name
            ORDER BY m.attack_id
        """,
        "params": {"technique": "T1003"},
        "desc": "Mitigations for a technique (e.g. T1003 OS Credential Dumping).",
    },
    # --- software / procedure link ----------------------------------------
    "software_using_technique": {
        "cypher": """
            MATCH (s:Software)-[:USES]->(t:Technique {attack_id: $technique})
            RETURN s.attack_id AS software, s.name AS name, s.software_type AS type
            ORDER BY s.software_type, s.attack_id
        """,
        "params": {"technique": "T1046"},
        "desc": "Software (malware/tool) that uses a technique — the procedure link.",
    },
    "most_used_techniques": {
        "cypher": """
            MATCH (s:Software)-[:USES]->(t:Technique)
            WHERE t.is_subtechnique = false
            RETURN t.attack_id AS technique, t.name AS name, count(s) AS software_count
            ORDER BY software_count DESC, t.attack_id
            LIMIT $limit
        """,
        "params": {"limit": 15},
        "desc": "Techniques most frequently implemented by known software.",
    },
    # --- sub-technique tree ------------------------------------------------
    "subtechniques_of": {
        "cypher": """
            MATCH (sub:Technique)-[:SUBTECHNIQUE_OF]->(t:Technique {attack_id: $technique})
            RETURN sub.attack_id AS subtechnique, sub.name AS name
            ORDER BY sub.attack_id
        """,
        "params": {"technique": "T1055"},
        "desc": "Sub-techniques of a parent technique (e.g. T1055 Process Injection).",
    },
    # --- keyword search (pre-embedding baseline, Task 1.3 will replace) ----
    "search_technique_by_name": {
        "cypher": """
            MATCH (t:Technique)
            WHERE toLower(t.name) CONTAINS toLower($keyword)
            RETURN t.attack_id AS technique, t.name AS name, t.is_subtechnique AS is_sub
            ORDER BY t.attack_id
            LIMIT $limit
        """,
        "params": {"keyword": "credential", "limit": 20},
        "desc": "Keyword search over technique names (baseline before embeddings in 1.3).",
    },
}


def run_named(driver: Driver, name: str, **overrides) -> list[dict]:
    """Run a named query, optionally overriding its default params."""
    spec = QUERIES[name]
    params = {**spec["params"], **overrides}
    with driver.session() as s:
        return [dict(rec) for rec in s.run(spec["cypher"], **params)]
