"""Task 1.1 / Step 3 — write processed artifacts + a human-readable report.

Outputs (all committed as evidence):
    data/processed/attack_entities.json
    data/processed/attack_edges.json
    data/processed/attack_counts.json
    reports/task_1_1_report.md
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from ..common import config
from ..common.paths import PROCESSED_DIR, RAW_DIR, REPORTS_DIR


def _write_json(path: Path, obj: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def write_artifacts(parsed: dict) -> dict[str, Path]:
    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    entities_path = PROCESSED_DIR / "attack_entities.json"
    edges_path = PROCESSED_DIR / "attack_edges.json"
    counts_path = PROCESSED_DIR / "attack_counts.json"
    report_path = REPORTS_DIR / "task_1_1_report.md"

    _write_json(entities_path, parsed["entities"])
    _write_json(edges_path, parsed["edges"])
    _write_json(counts_path, parsed["counts"])
    report_path.write_text(render_report(parsed), encoding="utf-8")

    return {
        "entities": entities_path,
        "edges": edges_path,
        "counts": counts_path,
        "report": report_path,
    }


def render_report(parsed: dict) -> str:
    c = parsed["counts"]
    ents = parsed["entities"]
    edges = parsed["edges"]

    # a few concrete samples for eyeballing
    by_id = {t["attack_id"]: t for t in ents["techniques"]}
    tactic_by_short = {t["shortname"]: t["attack_id"] for t in ents["tactics"]}

    def sample_tt(limit: int = 8) -> str:
        rows = []
        for e in edges["technique_tactic"][:limit]:
            rows.append(f"| {e['technique_id']} | {e['tactic_shortname']} | {e['tactic_id']} |")
        return "\n".join(rows)

    hist = c["relationship_type_histogram"]
    hist_rows = "\n".join(
        f"| {k} | {v:,} |" for k, v in sorted(hist.items(), key=lambda kv: -kv[1])
    )

    now = datetime.now(timezone.utc).isoformat()
    return f"""# Task 1.1 — MITRE ATT&CK STIX 2.1 Parse Report

Generated: {now}
Source: `{config.ATTACK_BUNDLE_URL}`
ATT&CK version: **{config.ATTACK_VERSION}** · STIX spec: **{c['spec_version']}**

## Object counts

| Metric | Value |
|---|---|
| Total STIX objects | {c['objects_total']:,} |
| `attack-pattern` (raw) | {c['attack_pattern_total']:,} |
| Active techniques (total) | {c['techniques_active']:,} |
| — top-level | {c['techniques_top_level_active']:,} |
| — sub-techniques | {c['subtechniques_active']:,} |
| Tactics (`x-mitre-tactic`) | {c['tactics']:,} |
| `course-of-action` (raw) | {c['course_of_action_total']:,} |
| Active mitigations | {c['mitigations_active']:,} |
| Malware | {c['malware']:,} |
| Tools | {c['tool']:,} |
| Intrusion sets (groups) | {c['intrusion_set']:,} |
| Campaigns | {c['campaign']:,} |

## Edge counts

| Edge | Value |
|---|---|
| Technique → Tactic | {c['edge_technique_tactic']:,} |
| Technique → Mitigation (raw `mitigates`) | {c['edge_mitigates_raw']:,} |
| Technique → Mitigation (active-active) | {c['edge_technique_mitigation']:,} |
| Software → Technique (raw `uses`) | {c['edge_uses_software_technique_raw']:,} |
| Software → Technique (active-active) | {c['edge_software_technique']:,} |
| — distinct techniques covered | {c['edge_software_technique_distinct_techniques']:,} |
| — distinct software | {c['edge_software_technique_distinct_software']:,} |
| Sub-technique → Technique (raw) | {c['edge_subtechnique_of_raw']:,} |
| Sub-technique → Technique (active-active) | {c['edge_subtechnique_of']:,} |

## `relationship` type histogram

| relationship_type | count |
|---|---|
{hist_rows}

## Sample Technique → Tactic edges

| technique | tactic shortname | tactic id |
|---|---|---|
{sample_tt()}

## Notes

- Tactic names are resolved via `x_mitre_shortname` (e.g. `execution` → {tactic_by_short.get('execution', 'n/a')}).
- Descriptions are truncated to 600 chars in `attack_entities.json`; full text remains in the raw bundle.
- Active = not `revoked` **and** not `x_mitre_deprecated`. The raw-vs-active gap is the classic
  parsing trap ({c['attack_pattern_total']:,} raw techniques → {c['techniques_active']:,} active;
  {c['course_of_action_total']:,} raw mitigations → {c['mitigations_active']:,} active).
- The {c['course_of_action_total'] - c['mitigations_active']:,} deprecated mitigations carry legacy
  **`T####` external ids** (not `M####`) from the old ATT&CK format where a mitigation was named
  after the technique it addressed — so mitigation-id checks apply to active objects only.
- MITRE sets `revoked`/`x_mitre_deprecated` on **objects**, not on `relationship` objects
  (all {c['relationships_total']:,} relationships here are clean). Endpoint activity is what
  actually filters edges — e.g. 2 sub-technique edges point to inactive sources, so the
  subtechnique-of edge count is 475, not the raw 477.
- v19 renamed tactic `TA0005` shortname to `stealth` (was `defense-evasion`) and added the
  `TA0112` `defense-impairment` tactic.
"""


if __name__ == "__main__":  # pragma: no cover
    from .parse_attack import parse_default_bundle

    paths = write_artifacts(parse_default_bundle())
    for k, v in paths.items():
        print(f"{k}: {v}")
