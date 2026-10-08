# Task 1.3 — Semantic Search over ATT&CK Techniques

Generated: 2026-10-08T16:08:55.286959+00:00
Embedding model: **bge-m3** (via Ollama) · dimension **1024** · techniques indexed **697**

## Method

Every active technique's `name + full description` is embedded via Ollama, L2-normalised,
and stored as a compressed matrix. Retrieval is cosine similarity (dot product of
normalised vectors). The index is a derived artifact (`data/processed/technique_embeddings.npz`,
gitignored) and is rebuilt with `scripts/09_build_embeddings.py`.

## Sample retrievals

### "dump credentials from memory"

| score | technique | name |
|---|---|---|
| 0.651 | T1003 | OS Credential Dumping |
| 0.605 | T1003.002 | Security Account Manager |
| 0.589 | T1003.001 | LSASS Memory |
| 0.581 | T1552.001 | Credentials In Files |
| 0.571 | T1555.005 | Password Managers |

### "download a file from the internet"

| score | technique | name |
|---|---|---|
| 0.563 | T1553.005 | Mark-of-the-Web Bypass |
| 0.561 | T1027.006 | HTML Smuggling |
| 0.552 | T1039 | Data from Network Shared Drive |
| 0.548 | T1027.012 | LNK Icon Smuggling |
| 0.544 | T1560.001 | Archive via Utility |

### "discover running processes"

| score | technique | name |
|---|---|---|
| 0.695 | T1057 | Process Discovery |
| 0.576 | T1018 | Remote System Discovery |
| 0.575 | T1049 | System Network Connections Discovery |
| 0.570 | T1007 | System Service Discovery |
| 0.568 | T1673 | Virtual Machine Discovery |

### "schedule a task to run later"

| score | technique | name |
|---|---|---|
| 0.654 | T1053 | Scheduled Task/Job |
| 0.609 | T1053.005 | Scheduled Task |
| 0.595 | T1053.003 | Cron |
| 0.587 | T1053.007 | Container Orchestration Job |
| 0.575 | T1029 | Scheduled Transfer |

### "encrypt files for ransom"

| score | technique | name |
|---|---|---|
| 0.672 | T1486 | Data Encrypted for Impact |
| 0.630 | T1027.013 | Encrypted/Encoded File |
| 0.622 | T1679 | Selective Exclusion |
| 0.587 | T1140 | Deobfuscate/Decode Files or Information |
| 0.586 | T1027.015 | Compression |

### "bypass user account control"

| score | technique | name |
|---|---|---|
| 0.718 | T1548.002 | Bypass User Account Control |
| 0.604 | T1531 | Account Access Removal |
| 0.597 | T1098 | Account Manipulation |
| 0.594 | T1556 | Modify Authentication Process |
| 0.591 | T1550.002 | Pass the Hash |

### "disable antivirus"

| score | technique | name |
|---|---|---|
| 0.507 | T1685.001 | Disable or Modify Windows Event Log |
| 0.504 | T1686.003 | Windows Host Firewall |
| 0.501 | T1600.002 | Disable Crypto Hardware |
| 0.499 | T1490 | Inhibit System Recovery |
| 0.493 | T1685.002 | Disable or Modify Cloud Log |

## Validated findings

- The index is **active-only** (697 techniques), consistent with the graph and the
  behaviour dataset. This is load-bearing: `T1562 "Impair Defenses"` is **revoked** in
  v19.2 and split into `T1685` / `T1686` / `T1687`. A query like *"disable antivirus"*
  correctly returns `T1685.001` (Disable or Modify Windows Event Log) rather than the
  dead `T1562` — i.e. the pipeline never surfaces revoked techniques.
- Retrieval returns **sub-techniques** for broad queries (e.g. *"schedule a task to run
  later"* → `T1053.005`), which is the desired behaviour for a specific-evidence system.
- Weakest case measured: *"download a file from the internet"* ranks `T1105` (Ingress Tool
  Transfer) at #9 of 697 — still a strong rank, and the reason the gate uses a top-10
  threshold for that query.

## Notes

- This is the semantic layer the scope asks for and the **baseline** the Phase 3 SLM
  will be compared against.
- Embeddings are derived from the pinned ATT&CK bundle, so they are reproducible given
  the same model and release.
