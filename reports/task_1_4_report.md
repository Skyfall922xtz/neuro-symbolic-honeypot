# Task 1.4 — Atomic Red Team Behaviour Dataset

Generated: 2026-10-08T22:17:41.490215+00:00
Source: `redcanaryco/atomic-red-team` @ `388942adbd9641f4dfdcf079d7efe9a75ec0ac43` (shallow clone) · `atomics/T####/*.yaml`

## Ingestion

| Metric | Value |
|---|---|
| YAML files found | 344 |
| Read locally | 342 |
| Recovered via GitHub raw (AV-blocked locally) | 2 |
| Permanently blocked | 0 |

Recovered: atomics/T1518/T1518.yaml, atomics/T1548.002/T1548.002.yaml
Blocked: none

Windows Defender blocks local reads of a few Atomic Red Team payload files
(they contain real attack code). Those are recovered from GitHub raw pinned to the
clone's commit SHA, so no technique is silently dropped.

## Summary

| Metric | Value |
|---|---|
| Behaviour records | 1,878 |
| Distinct techniques | 344 |
| Sub-technique records | 1,051 |
| Train / test | 1,462 / 416 |
| Tests per technique (min / max) | 1 / 92 |
| elevation_required rows | 697 |
| has_network rows | 546 |

## Split

Stratified by technique (seed 42, 20% test). Every technique with >=2 tests appears
in both sides; single-test techniques go to train. Splitting by *test* (not by raw
row) avoids the same atomic leaking across train and test.

## Platform distribution

| platform | records |
|---|---|
| windows | 1254 |
| linux | 272 |
| multi | 164 |
| macos | 108 |
| containers | 18 |
| azure-ad | 18 |
| iaas:aws | 17 |
| iaas:azure | 15 |
| office-365 | 7 |
| iaas:gcp | 5 |

## Executor distribution

| executor | records |
|---|---|
| powershell | 734 |
| command_prompt | 563 |
| sh | 435 |
| bash | 130 |
| manual | 16 |

## Most common primary binaries

| binary | records |
|---|---|
| reg | 145 |
| echo | 77 |
| sudo | 74 |
|  | 59 |
| iex(new-object | 45 |
| if | 42 |
| [net.servicepointmanager]::securityprotocol | 38 |
| import-module | 35 |
| net | 32 |
| start-process | 31 |
| find | 28 |
| copy | 25 |
| mkdir | 25 |
| wmic | 20 |
| new-item | 19 |

## Techniques with the most tests

| technique | records |
|---|---|
| T1112 | 92 |
| T1685 | 78 |
| T1082 | 41 |
| T1105 | 39 |
| T1552.001 | 32 |
| T1548.002 | 28 |
| T1686 | 25 |
| T1087.002 | 24 |
| T1018 | 23 |
| T1059.001 | 22 |

## Coverage against the ATT&CK knowledge graph (Task 1.1)

| Metric | Value |
|---|---|
| Techniques present in Atomic Red Team | 344 |
| Of those, present in the ATT&CK KG | 344 |
| Not in the KG | 0 |

Not in KG: none

## Columns

`technique_id, technique_name, sub_technique, test_guid, test_name, executor,
platform, elevation_required, primary_binary, has_network, has_pipe_or_redirect,
has_path, arg_count, command_length_bucket, split, command`

## Notes

- `file_access` and `prev_action` (from the plan's behaviour-record sketch) are NOT
  derivable from Atomic Red Team — they are honeypot *session* concepts and will be
  populated by the replay harness in Phase 4. This dataset covers command + executor
  context only.
- Attributes are deliberately simple; Task 2.1 will refine the discretization.
