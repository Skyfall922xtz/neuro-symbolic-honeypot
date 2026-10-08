"""gnsr — Granular Neuro-Symbolic Reasoning for Adaptive Honeypots.

Package layout mirrors the four project phases:
    kg         -> Phase 1: MITRE ATT&CK knowledge graph
    granular   -> Phase 2: Rough/Fuzzy granular reasoning layer
    reasoning  -> Phase 3: neuro-symbolic reasoning engine
    honeypot   -> Phase 3/4: sensor + deterministic replay harness
    eval       -> Phase 4: metrics, ablation, baselines
    common     -> shared config / path / logging helpers
"""

__version__ = "0.1.0"
