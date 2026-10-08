# Task 1.1 — MITRE ATT&CK STIX 2.1 Parse Report

Generated: 2026-10-08T15:34:04.870306+00:00
Source: `https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-19.2.json`
ATT&CK version: **19.2** · STIX spec: **2.1**

## Object counts

| Metric | Value |
|---|---|
| Total STIX objects | 26,086 |
| `attack-pattern` (raw) | 858 |
| Active techniques (total) | 697 |
| — top-level | 222 |
| — sub-techniques | 475 |
| Tactics (`x-mitre-tactic`) | 15 |
| `course-of-action` (raw) | 268 |
| Active mitigations | 44 |
| Malware | 733 |
| Tools | 95 |
| Intrusion sets (groups) | 191 |
| Campaigns | 56 |

## Edge counts

| Edge | Value |
|---|---|
| Technique → Tactic | 872 |
| Technique → Mitigation (raw `mitigates`) | 1,448 |
| Technique → Mitigation (active-active) | 1,448 |
| Software → Technique (raw `uses`) | 11,362 |
| Software → Technique (active-active) | 11,362 |
| — distinct techniques covered | 494 |
| — distinct software | 825 |
| Sub-technique → Technique (raw) | 477 |
| Sub-technique → Technique (active-active) | 475 |

## `relationship` type histogram

| relationship_type | count |
|---|---|
| uses | 18,457 |
| mitigates | 1,448 |
| detects | 697 |
| subtechnique-of | 477 |
| revoked-by | 157 |
| attributed-to | 26 |

## Sample Technique → Tactic edges

| technique | tactic shortname | tactic id |
|---|---|---|
| T1055.011 | stealth | TA0005 |
| T1055.011 | privilege-escalation | TA0004 |
| T1053.005 | execution | TA0002 |
| T1053.005 | persistence | TA0003 |
| T1053.005 | privilege-escalation | TA0004 |
| T1205.002 | stealth | TA0005 |
| T1205.002 | persistence | TA0003 |
| T1205.002 | command-and-control | TA0011 |

## Notes

- Tactic names are resolved via `x_mitre_shortname` (e.g. `execution` → TA0002).
- Descriptions are truncated to 600 chars in `attack_entities.json`; full text remains in the raw bundle.
- Active = not `revoked` **and** not `x_mitre_deprecated`. The raw-vs-active gap is the classic
  parsing trap (858 raw techniques → 697 active;
  268 raw mitigations → 44 active).
- The 224 deprecated mitigations carry legacy
  **`T####` external ids** (not `M####`) from the old ATT&CK format where a mitigation was named
  after the technique it addressed — so mitigation-id checks apply to active objects only.
- MITRE sets `revoked`/`x_mitre_deprecated` on **objects**, not on `relationship` objects
  (all 21,262 relationships here are clean). Endpoint activity is what
  actually filters edges — e.g. 2 sub-technique edges point to inactive sources, so the
  subtechnique-of edge count is 475, not the raw 477.
- v19 renamed tactic `TA0005` shortname to `stealth` (was `defense-evasion`) and added the
  `TA0112` `defense-impairment` tactic.
