"""Task 1.1 / Step 4 — verification battery for the ATT&CK parse.

`run_checks(parsed)` returns a list of {name, ok, detail} dicts. It is shared by
`scripts/03_verify_task_1_1.py` (human gate) and `tests/test_parse_attack.py`
(pytest). The expected counts are EXACT because the bundle release is pinned and
immutable (enterprise-attack-19.2); a mismatch means either a parser regression or
an accidental version bump -- both of which should fail loudly.
"""

from __future__ import annotations

import re

# Expected profile for Enterprise ATT&CK v19.2 (verified 2026-10-08).
EXPECTED = {
    "spec_version": "2.1",
    "objects_total": 26086,
    "attack_pattern_total": 858,
    "techniques_active": 697,
    "techniques_top_level_active": 222,
    "subtechniques_active": 475,
    "tactics": 15,
    "tactics_active": 15,
    "course_of_action_total": 268,
    "mitigations_active": 44,
    "software_total": 828,
    "software_active": 825,
    "groups_active": 176,
    "campaigns_active": 56,
    "edge_technique_mitigation": 1448,
    "edge_software_technique": 11362,
    "edge_subtechnique_of": 475,
}

_RE_TECH = re.compile(r"^T\d{4}(\.\d{3})?$")
_RE_TACTIC = re.compile(r"^TA\d{4}$")
_RE_MITIG = re.compile(r"^M\d{4}$")
_RE_SOFT = re.compile(r"^S\d{4}$")


def run_checks(parsed: dict) -> list[dict]:
    c = parsed["counts"]
    ents = parsed["entities"]
    edges = parsed["edges"]
    checks: list[dict] = []

    def add(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"name": name, "ok": bool(ok), "detail": detail})

    # ---- exact count checks ------------------------------------------------
    for key, want in EXPECTED.items():
        got = c.get(key)
        add(f"count:{key}=={want}", got == want, f"got {got}")

    # ---- structural invariants --------------------------------------------
    tech_by_id = {t["attack_id"]: t for t in ents["techniques"]}
    add("technique ids well-formed",
        all(_RE_TECH.match(t["attack_id"] or "") for t in ents["techniques"]),
        "all attack-pattern external_ids match T####(.###)?")
    add("tactic ids well-formed",
        all(_RE_TACTIC.match(t["attack_id"] or "") for t in ents["tactics"]),
        "all x-mitre-tactic ids match TA####")
    add("mitigation ids well-formed (active)",
        all(_RE_MITIG.match(m["attack_id"] or "")
            for m in ents["mitigations"] if not m["revoked"] and not m["deprecated"]),
        "active course-of-action ids match M#### (224 deprecated COAs carry legacy T#### ids)")
    add("software ids well-formed",
        all(_RE_SOFT.match(s["attack_id"] or "") for s in ents["software"]),
        "all malware/tool ids match S####")

    active_top = [t for t in ents["techniques"]
                  if not t["revoked"] and not t["deprecated"] and not t["is_subtechnique"]]
    missing_tactic = [t["attack_id"] for t in active_top if not t["tactic_shortnames"]]
    add("every active top-level technique has >=1 tactic", not missing_tactic,
        f"missing: {missing_tactic[:5]}")

    add("subtechnique_of count == active subtechniques",
        c["edge_subtechnique_of"] == c["subtechniques_active"],
        f"{c['edge_subtechnique_of']} vs {c['subtechniques_active']}")

    add("every subtechnique has a parent",
        len({e["subtechnique_id"] for e in edges["subtechnique_of"]}) == c["subtechniques_active"],
        "distinct sub-techniques in edges == active sub-techniques")

    # ---- golden assertions -------------------------------------------------
    def has_tactic(tech_id: str, short: str) -> bool:
        return any(e["technique_id"] == tech_id and e["tactic_shortname"] == short
                   for e in edges["technique_tactic"])

    add("golden: T1047 in tactic 'execution'", has_tactic("T1047", "execution"))
    add("golden: T1055.011 subtechnique-of T1055",
        any(e["subtechnique_id"] == "T1055.011" and e["technique_id"] == "T1055"
            for e in edges["subtechnique_of"]))
    add("golden: M1031 mitigates T1568",
        any(e["mitigation_id"] == "M1031" and e["technique_id"] == "T1568"
            for e in edges["technique_mitigation"]))
    add("golden: S0061 uses T1046",
        any(e["software_id"] == "S0061" and e["technique_id"] == "T1046"
            for e in edges["software_technique"]))
    t1059 = tech_by_id.get("T1059")
    add("golden: T1059 is top-level with >=1 sub-technique",
        bool(t1059 and not t1059["is_subtechnique"]
             and any(e["technique_id"] == "T1059" for e in edges["subtechnique_of"])))

    return checks
