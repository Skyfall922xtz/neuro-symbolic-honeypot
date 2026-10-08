"""Phase 1 — MITRE ATT&CK knowledge graph construction.

Modules:
    fetch_attack  (Task 1.1) download + manifest the pinned STIX bundle
    parse_attack  (Task 1.1) extract entities + relationships from STIX 2.1
    build_graph   (Task 1.2) load parsed data into Neo4j
    semantic_search (Task 1.3) embedding-based retrieval
"""
