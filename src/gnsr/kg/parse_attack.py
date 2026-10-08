"""Task 1.1 / Step 2 — parse the MITRE ATT&CK STIX 2.1 bundle.

We parse with the standard library `json` on purpose: the ATT&CK bundle is a
plain STIX 2.1 bundle and owning the relationship wiring is part of the research
contribution. `stix2` is only used as an optional validator elsewhere.

STIX 2.1 mechanics we rely on (and the traps they hide):
  * Attack IDs (T####, TA####, M####, S####) live in
    `external_references` where `source_name == "mitre-attack"`.
  * Technique -> Tactic is NOT a relationship object; it is the
    `kill_chain_phases[].phase_name` (a tactic *shortname*) on the attack-pattern.
  * Technique -> Mitigation is a `relationship` of type "mitigates"
    (source = course-of-action, target = attack-pattern).
  * Procedure -> Software is a `relationship` of type "uses"
    (source = malware/tool, target = attack-pattern). `uses` is OVERLOADED:
    software->software and group->technique edges also exist and must be filtered.
  * Sub-technique -> Technique is a `relationship` of type "subtechnique-of".
  * `revoked` and `x_mitre_deprecated` are SEPARATE flags and both must be
    filtered (naive parsing inflates techniques 697 -> 858 and mitigations 44 -> 268).

Task 1.5 additions (the material Task 1.1 left on the table):
  * `uses` is overloaded across FOUR source types. Task 1.1 took only malware/tool ->
    technique; the same relationship type also carries group -> technique (4,628),
    campaign -> technique (1,146) and group/campaign -> software (1,321).
  * **Procedure text**: 18,452 of the 18,457 `uses` relationships carry a prose
    description of HOW the actor used the technique. That text is behavioural, i.e.
    exactly what a honeypot observes, and is exposed via `procedure_texts()`.
  * The v19 **detection layer**: `x-mitre-detection-strategy` (699) -detects->
    technique (697 edges), each strategy holding `x_mitre_analytic_refs`; each
    `x-mitre-analytic` (1,758) names the log sources and channels it watches and the
    platforms it applies to; `x-mitre-data-component` (109) and `x-mitre-data-source`
    (38) sit underneath. This is the defensive half of ATT&CK and it tells a honeypot
    what telemetry to fake.
  * `revoked-by` (157) and `attributed-to` (26).
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from ..common import config
from ..common.paths import RAW_DIR

_DESC_LIMIT = 600  # keep processed artifacts small; full text stays in the raw bundle


def _attack_id(obj: dict) -> str | None:
    """Return the ATT&CK external id (T####/TA####/M####/S####) or None."""
    for ref in obj.get("external_references") or []:
        if ref.get("source_name") == config.ATTACK_EXTERNAL_SOURCE:
            return ref.get("external_id")
    return None


def _is_active(obj: dict) -> bool:
    """Active == not revoked AND not deprecated."""
    return not obj.get("revoked", False) and not obj.get("x_mitre_deprecated", False)


def _desc(obj: dict) -> str:
    text = (obj.get("description") or "").strip()
    return text[:_DESC_LIMIT] + ("…" if len(text) > _DESC_LIMIT else "")


def load_bundle(path: Path) -> dict:
    with path.open(encoding="utf-8") as fh:
        return json.load(fh)


def parse_bundle(bundle: dict) -> dict:
    """Turn a raw STIX bundle into {entities, edges, counts}."""
    objects = bundle.get("objects", [])
    by_id: dict[str, dict] = {o["id"]: o for o in objects if "id" in o}

    # ---- classify objects by STIX type -------------------------------------
    patterns = [o for o in objects if o.get("type") == "attack-pattern"]
    tactics_raw = [o for o in objects if o.get("type") == "x-mitre-tactic"]
    mitigations = [o for o in objects if o.get("type") == "course-of-action"]
    malware = [o for o in objects if o.get("type") == "malware"]
    tools = [o for o in objects if o.get("type") == "tool"]
    groups = [o for o in objects if o.get("type") == "intrusion-set"]
    campaigns = [o for o in objects if o.get("type") == "campaign"]
    det_strategies = [o for o in objects if o.get("type") == "x-mitre-detection-strategy"]
    analytics = [o for o in objects if o.get("type") == "x-mitre-analytic"]
    data_components = [o for o in objects if o.get("type") == "x-mitre-data-component"]
    data_sources = [o for o in objects if o.get("type") == "x-mitre-data-source"]
    relationships = [o for o in objects if o.get("type") == "relationship"]

    # ---- tactic shortname -> ATT&CK id (TA####) ----------------------------
    tactic_id_by_shortname: dict[str, str] = {}
    for t in tactics_raw:
        sn = t.get("x_mitre_shortname")
        if sn:
            tactic_id_by_shortname[sn] = _attack_id(t) or ""

    # ---- entities ----------------------------------------------------------
    def _technique(o: dict) -> dict:
        return {
            "stix_id": o["id"],
            "attack_id": _attack_id(o),
            "name": o.get("name"),
            "is_subtechnique": bool(o.get("x_mitre_is_subtechnique", False)),
            "platforms": o.get("x_mitre_platforms", []),
            "tactic_shortnames": [p.get("phase_name") for p in (o.get("kill_chain_phases") or [])],
            "description": _desc(o),
            "revoked": bool(o.get("revoked", False)),
            "deprecated": bool(o.get("x_mitre_deprecated", False)),
        }

    techniques = [_technique(o) for o in patterns]
    tactics = [
        {
            "stix_id": o["id"],
            "attack_id": _attack_id(o),
            "name": o.get("name"),
            "shortname": o.get("x_mitre_shortname"),
            "description": _desc(o),
            "revoked": bool(o.get("revoked", False)),
            "deprecated": bool(o.get("x_mitre_deprecated", False)),
        }
        for o in tactics_raw
    ]
    mitigation_entities = [
        {
            "stix_id": o["id"],
            "attack_id": _attack_id(o),
            "name": o.get("name"),
            "description": _desc(o),
            "revoked": bool(o.get("revoked", False)),
            "deprecated": bool(o.get("x_mitre_deprecated", False)),
        }
        for o in mitigations
    ]
    software_entities = [
        {
            "stix_id": o["id"],
            "attack_id": _attack_id(o),
            "name": o.get("name"),
            "software_type": o.get("type"),  # "malware" | "tool"
            "revoked": bool(o.get("revoked", False)),
            "deprecated": bool(o.get("x_mitre_deprecated", False)),
        }
        for o in (malware + tools)
    ]
    group_entities = [
        {
            "stix_id": o["id"],
            "attack_id": _attack_id(o),
            "name": o.get("name"),
            "revoked": bool(o.get("revoked", False)),
            "deprecated": bool(o.get("x_mitre_deprecated", False)),
        }
        for o in groups
    ]
    campaign_entities = [
        {
            "stix_id": o["id"],
            "attack_id": _attack_id(o),
            "name": o.get("name"),
            "revoked": bool(o.get("revoked", False)),
            "deprecated": bool(o.get("x_mitre_deprecated", False)),
        }
        for o in campaigns
    ]

    # ---- Task 1.5: the v19 detection layer --------------------------------
    # Analytics are numerous (1,758) so their prose is truncated harder than the
    # technique descriptions, to keep the committed artifact small.
    def _short(text: str | None, limit: int) -> str:
        text = (text or "").strip()
        return text[:limit] + ("…" if len(text) > limit else "")

    detection_strategy_entities = [
        {
            "stix_id": o["id"],
            "attack_id": _attack_id(o),
            "name": o.get("name"),
            "analytic_refs": list(o.get("x_mitre_analytic_refs") or []),
            "revoked": bool(o.get("revoked", False)),
            "deprecated": bool(o.get("x_mitre_deprecated", False)),
        }
        for o in det_strategies
    ]
    analytic_entities = [
        {
            "stix_id": o["id"],
            "name": o.get("name"),
            "platforms": o.get("x_mitre_platforms", []),
            "log_sources": [
                {
                    "data_component": ls.get("x_mitre_data_component_ref"),
                    "name": ls.get("name"),
                    "channel": ls.get("channel"),
                }
                for ls in (o.get("x_mitre_log_source_references") or [])
            ],
            "description": _short(o.get("description"), 300),
            "revoked": bool(o.get("revoked", False)),
            "deprecated": bool(o.get("x_mitre_deprecated", False)),
        }
        for o in analytics
    ]
    data_component_entities = [
        {
            "stix_id": o["id"],
            "name": o.get("name"),
            "description": _short(o.get("description"), 300),
            "revoked": bool(o.get("revoked", False)),
            "deprecated": bool(o.get("x_mitre_deprecated", False)),
        }
        for o in data_components
    ]
    data_source_entities = [
        {
            "stix_id": o["id"],
            "name": o.get("name"),
            "platforms": o.get("x_mitre_platforms", []),
            "collection_layers": o.get("x_mitre_collection_layers", []),
            "revoked": bool(o.get("revoked", False)),
            "deprecated": bool(o.get("x_mitre_deprecated", False)),
        }
        for o in data_sources
    ]

    # stix_id -> attack_id for edge resolution
    aid = {o["id"]: _attack_id(o) for o in objects if "id" in o}

    # ---- edges -------------------------------------------------------------
    # 1) Technique -> Tactic (from kill_chain_phases, not a relationship)
    technique_tactic: list[dict] = []
    for t in techniques:
        if not _is_active(by_id[t["stix_id"]]):
            continue
        for sn in t["tactic_shortnames"]:
            if not sn:
                continue
            technique_tactic.append(
                {
                    "technique_id": t["attack_id"],
                    "tactic_shortname": sn,
                    "tactic_id": tactic_id_by_shortname.get(sn, ""),
                }
            )

    # Invariant for every stored edge list: relationship is active AND both
    # endpoints are active. (In this bundle MITRE never sets revoked/deprecated on
    # relationship objects -- it removes them or flags the endpoints -- so the
    # endpoint check is what actually does the filtering.)
    def _edge_ok(r: dict, src: dict, tgt: dict) -> bool:
        return _is_active(r) and _is_active(src) and _is_active(tgt)

    # 2) Technique -> Mitigation ("mitigates": COA -> attack-pattern)
    technique_mitigation: list[dict] = []
    mitigates_raw = 0
    for r in relationships:
        if r.get("relationship_type") != "mitigates":
            continue
        src, tgt = by_id.get(r.get("source_ref")), by_id.get(r.get("target_ref"))
        if not src or not tgt:
            continue
        if src.get("type") != "course-of-action" or tgt.get("type") != "attack-pattern":
            continue
        mitigates_raw += 1
        if not _edge_ok(r, src, tgt):
            continue
        technique_mitigation.append(
            {"mitigation_id": aid.get(src["id"]), "technique_id": aid.get(tgt["id"])}
        )

    # 3) Software -> Technique ("uses": malware/tool -> attack-pattern)
    software_technique: list[dict] = []
    uses_software_raw = 0
    for r in relationships:
        if r.get("relationship_type") != "uses":
            continue
        src, tgt = by_id.get(r.get("source_ref")), by_id.get(r.get("target_ref"))
        if not src or not tgt:
            continue
        if src.get("type") not in ("malware", "tool") or tgt.get("type") != "attack-pattern":
            continue
        uses_software_raw += 1
        if not _edge_ok(r, src, tgt):
            continue
        software_technique.append(
            {
                "software_id": aid.get(src["id"]),
                "software_type": src.get("type"),
                "technique_id": aid.get(tgt["id"]),
            }
        )

    # 4) Sub-technique -> Technique ("subtechnique-of": attack-pattern -> attack-pattern)
    subtechnique_of: list[dict] = []
    subtechnique_of_raw = 0
    for r in relationships:
        if r.get("relationship_type") != "subtechnique-of":
            continue
        src, tgt = by_id.get(r.get("source_ref")), by_id.get(r.get("target_ref"))
        if not src or not tgt:
            continue
        if src.get("type") != "attack-pattern" or tgt.get("type") != "attack-pattern":
            continue
        subtechnique_of_raw += 1
        if not _edge_ok(r, src, tgt):
            continue
        subtechnique_of.append(
            {
                "subtechnique_id": aid.get(src["id"]),
                "technique_id": aid.get(tgt["id"]),
            }
        )

    # ---- Task 1.5: the rest of the overloaded "uses" relationship ----------
    # Same relationship_type, four different source types. Procedure text rides on
    # these edges; we record that it EXISTS and how long it is, but keep the prose
    # itself out of the committed artifact (see `procedure_texts()`).
    group_technique: list[dict] = []
    campaign_technique: list[dict] = []
    group_software: list[dict] = []
    campaign_software: list[dict] = []
    uses_counts = {"software_technique": 0, "group_technique": 0, "campaign_technique": 0,
                   "group_software": 0, "campaign_software": 0}
    procedure_chars = 0

    for r in relationships:
        if r.get("relationship_type") != "uses":
            continue
        src, tgt = by_id.get(r.get("source_ref")), by_id.get(r.get("target_ref"))
        if not src or not tgt:
            continue
        st, tt = src.get("type"), tgt.get("type")
        has_text = bool((r.get("description") or "").strip())
        if has_text:
            procedure_chars += len(r["description"])

        if st in ("malware", "tool") and tt == "attack-pattern":
            continue                      # already handled above
        if not _edge_ok(r, src, tgt):
            continue

        common = {"has_procedure": has_text,
                  "procedure_chars": len(r.get("description") or "")}
        if st == "intrusion-set" and tt == "attack-pattern":
            uses_counts["group_technique"] += 1
            group_technique.append({"group_id": aid.get(src["id"]),
                                    "technique_id": aid.get(tgt["id"]), **common})
        elif st == "campaign" and tt == "attack-pattern":
            uses_counts["campaign_technique"] += 1
            campaign_technique.append({"campaign_id": aid.get(src["id"]),
                                       "technique_id": aid.get(tgt["id"]), **common})
        elif st == "intrusion-set" and tt in ("malware", "tool"):
            uses_counts["group_software"] += 1
            group_software.append({"group_id": aid.get(src["id"]),
                                   "software_id": aid.get(tgt["id"]),
                                   "software_type": tt, **common})
        elif st == "campaign" and tt in ("malware", "tool"):
            uses_counts["campaign_software"] += 1
            campaign_software.append({"campaign_id": aid.get(src["id"]),
                                      "software_id": aid.get(tgt["id"]),
                                      "software_type": tt, **common})

    # ---- Task 1.5: detection layer edges -----------------------------------
    detection_strategy_technique: list[dict] = []
    detects_raw = 0
    for r in relationships:
        if r.get("relationship_type") != "detects":
            continue
        src, tgt = by_id.get(r.get("source_ref")), by_id.get(r.get("target_ref"))
        if not src or not tgt:
            continue
        if src.get("type") != "x-mitre-detection-strategy" or tgt.get("type") != "attack-pattern":
            continue
        detects_raw += 1
        if not _edge_ok(r, src, tgt):
            continue
        detection_strategy_technique.append(
            {"strategy_stix": src["id"], "strategy_id": aid.get(src["id"]),
             "strategy_name": src.get("name"), "technique_id": aid.get(tgt["id"])}
        )

    # strategy -> analytic (from x_mitre_analytic_refs, not a relationship object)
    detection_strategy_analytic: list[dict] = []
    for s in detection_strategy_entities:
        if s["revoked"] or s["deprecated"]:
            continue
        for ref in s["analytic_refs"]:
            detection_strategy_analytic.append(
                {"strategy_stix": s["stix_id"], "analytic_stix": ref})

    # analytic -> data component (from x_mitre_log_source_references)
    analytic_data_component: list[dict] = []
    for a in analytic_entities:
        if a["revoked"] or a["deprecated"]:
            continue
        for ls in a["log_sources"]:
            if ls["data_component"]:
                analytic_data_component.append(
                    {"analytic_stix": a["stix_id"],
                     "data_component_stix": ls["data_component"],
                     "log_source_name": ls["name"]})

    # ---- Task 1.5: revoked-by / attributed-to ------------------------------
    revoked_by: list[dict] = []
    attributed_to: list[dict] = []
    for r in relationships:
        rt = r.get("relationship_type")
        if rt not in ("revoked-by", "attributed-to"):
            continue
        src, tgt = by_id.get(r.get("source_ref")), by_id.get(r.get("target_ref"))
        if not src or not tgt:
            continue
        if rt == "revoked-by":
            revoked_by.append({"source_stix": src["id"], "source_attack_id": aid.get(src["id"]),
                               "target_stix": tgt["id"], "target_attack_id": aid.get(tgt["id"])})
        else:
            attributed_to.append({"source_attack_id": aid.get(src["id"]),
                                  "source_type": src.get("type"),
                                  "target_attack_id": aid.get(tgt["id"]),
                                  "target_type": tgt.get("type")})

    # ---- counts ------------------------------------------------------------
    active_techniques = [t for t in techniques if not t["revoked"] and not t["deprecated"]]
    counts = {
        "spec_version": bundle.get("spec_version")
        or next((o.get("spec_version") for o in objects if o.get("spec_version")), "unknown"),
        "objects_total": len(objects),
        "attack_pattern_total": len(patterns),
        "techniques_active": len(active_techniques),
        "techniques_top_level_active": sum(1 for t in active_techniques if not t["is_subtechnique"]),
        "subtechniques_active": sum(1 for t in active_techniques if t["is_subtechnique"]),
        "tactics": len(tactics),
        "tactics_active": sum(1 for t in tactics if not t["revoked"] and not t["deprecated"]),
        "course_of_action_total": len(mitigations),
        "mitigations_active": sum(1 for m in mitigation_entities if not m["revoked"] and not m["deprecated"]),
        "malware": len(malware),
        "tool": len(tools),
        "software_total": len(malware) + len(tools),
        "software_active": sum(1 for s in software_entities if not s["revoked"] and not s["deprecated"]),
        "intrusion_set": len(groups),
        "groups_active": sum(1 for g in group_entities if not g["revoked"] and not g["deprecated"]),
        "campaign": len(campaigns),
        "campaigns_active": sum(1 for c in campaign_entities if not c["revoked"] and not c["deprecated"]),
        "relationships_total": len(relationships),
        "relationship_type_histogram": dict(Counter(r.get("relationship_type") for r in relationships)),
        # edges (stored lists are active-active; *_raw keys expose the pre-filter count)
        "edge_technique_tactic": len(technique_tactic),
        "edge_mitigates_raw": mitigates_raw,
        "edge_technique_mitigation": len(technique_mitigation),
        "edge_uses_software_technique_raw": uses_software_raw,
        "edge_software_technique": len(software_technique),
        "edge_software_technique_distinct_techniques": len({e["technique_id"] for e in software_technique}),
        "edge_software_technique_distinct_software": len({e["software_id"] for e in software_technique}),
        "edge_subtechnique_of_raw": subtechnique_of_raw,
        "edge_subtechnique_of": len(subtechnique_of),
        # --- Task 1.5 ---
        "detection_strategy": len(det_strategies),
        "detection_strategy_active": sum(1 for s in detection_strategy_entities
                                         if not s["revoked"] and not s["deprecated"]),
        "analytic": len(analytics),
        "analytic_active": sum(1 for a in analytic_entities if not a["revoked"] and not a["deprecated"]),
        "data_component": len(data_components),
        "data_source": len(data_sources),
        "edge_group_technique": len(group_technique),
        "edge_group_technique_distinct_groups": len({e["group_id"] for e in group_technique}),
        "edge_group_technique_distinct_techniques": len({e["technique_id"] for e in group_technique}),
        "edge_campaign_technique": len(campaign_technique),
        "edge_group_software": len(group_software),
        "edge_campaign_software": len(campaign_software),
        "edge_detects_raw": detects_raw,
        "edge_detection_strategy_technique": len(detection_strategy_technique),
        "edge_detection_strategy_analytic": len(detection_strategy_analytic),
        "edge_analytic_data_component": len(analytic_data_component),
        "edge_revoked_by": len(revoked_by),
        "edge_attributed_to": len(attributed_to),
        "uses_counts": uses_counts,
        # procedure text rides on the `uses` edges; only aggregate stats are committed
        "procedure_edges_with_text": sum(
            1 for e in (group_technique + campaign_technique + group_software + campaign_software)
            if e["has_procedure"]
        ),
        "procedure_chars_total": procedure_chars,
    }

    return {
        "entities": {
            "techniques": techniques,
            "tactics": tactics,
            "mitigations": mitigation_entities,
            "software": software_entities,
            "groups": group_entities,
            "campaigns": campaign_entities,
            "detection_strategies": detection_strategy_entities,
            "analytics": analytic_entities,
            "data_components": data_component_entities,
            "data_sources": data_source_entities,
        },
        "edges": {
            "technique_tactic": technique_tactic,
            "technique_mitigation": technique_mitigation,
            "software_technique": software_technique,
            "subtechnique_of": subtechnique_of,
            "group_technique": group_technique,
            "campaign_technique": campaign_technique,
            "group_software": group_software,
            "campaign_software": campaign_software,
            "detection_strategy_technique": detection_strategy_technique,
            "detection_strategy_analytic": detection_strategy_analytic,
            "analytic_data_component": analytic_data_component,
            "revoked_by": revoked_by,
            "attributed_to": attributed_to,
        },
        "counts": counts,
    }


def procedure_texts(path: Path | None = None) -> list[dict]:
    """Procedure descriptions carried by the `uses` relationships (Tasks 1.5 / 1.6).

    Task 1.1 threw these away. 18,452 of the 18,457 `uses` edges carry a paragraph
    describing HOW a specific actor or piece of software used a specific technique —
    e.g. "During [Operation Dream Job], [Lazarus Group] deployed malware designed not
    to run on computers set up in specific locales...". That is *behavioural* text,
    which is far closer to what a honeypot observes than a technique definition, so it
    is the natural corpus for the semantic layer (Task 1.3 / 1.6).

    Read straight from the pinned raw bundle rather than the committed artifact, so the
    prose never has to be duplicated into `data/processed/`.

    Returns one record per (source, target) procedure example, with active endpoints only.
    """
    path = path or (RAW_DIR / config.ATTACK_BUNDLE_FILENAME)
    if not path.exists():
        raise FileNotFoundError(f"{path} not found -- run scripts/01_fetch_attack.py first")
    bundle = load_bundle(path)
    by_id = {o["id"]: o for o in bundle.get("objects", []) if "id" in o}
    aid = {o["id"]: _attack_id(o) for o in by_id.values()}

    out: list[dict] = []
    for r in bundle.get("objects", []):
        if r.get("type") != "relationship" or r.get("relationship_type") != "uses":
            continue
        text = (r.get("description") or "").strip()
        if not text:
            continue
        src, tgt = by_id.get(r.get("source_ref")), by_id.get(r.get("target_ref"))
        if not src or not tgt or not _is_active(src) or not _is_active(tgt):
            continue
        out.append(
            {
                "source_attack_id": aid.get(src["id"]),
                "source_type": src.get("type"),
                "source_name": src.get("name"),
                "target_attack_id": aid.get(tgt["id"]),
                # `uses` targets are attack-patterns OR software; keep the type so a
                # consumer can filter to techniques (Task 1.6 embeds technique text).
                "target_type": tgt.get("type"),
                "target_name": tgt.get("name"),
                "text": text,
            }
        )
    out.sort(key=lambda r: (r["target_attack_id"] or "", r["source_attack_id"] or ""))
    return out


def parse_default_bundle() -> dict:
    """Parse the pinned bundle from data/raw."""
    path = RAW_DIR / config.ATTACK_BUNDLE_FILENAME
    if not path.exists():
        raise FileNotFoundError(f"{path} not found -- run scripts/01_fetch_attack.py first")
    return parse_bundle(load_bundle(path))


def technique_embedding_texts(path: Path | None = None) -> list[dict]:
    """Active techniques with FULL description text, for the semantic layer (1.3).

    `attack_entities.json` truncates descriptions to keep the committed artifact
    small, so the embedding builder reads the raw bundle instead.
    """
    path = path or (RAW_DIR / config.ATTACK_BUNDLE_FILENAME)
    if not path.exists():
        raise FileNotFoundError(f"{path} not found -- run scripts/01_fetch_attack.py first")
    bundle = load_bundle(path)
    out: list[dict] = []
    for obj in bundle.get("objects", []):
        if obj.get("type") != "attack-pattern" or not _is_active(obj):
            continue
        attack_id = _attack_id(obj)
        if not attack_id:
            continue
        name = obj.get("name") or ""
        desc = (obj.get("description") or "").strip()
        out.append({"attack_id": attack_id, "name": name, "text": f"{name}. {desc}".strip()})
    out.sort(key=lambda r: r["attack_id"])
    return out
