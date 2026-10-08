# Granular Neuro-Symbolic Reasoning for Adaptive Honeypots

Project #2 (*The Defender*) — CS0447 Information Granular Computing.
An adaptive neuro-symbolic honeypot that combines a **MITRE ATT&CK knowledge graph**,
a **local small language model**, and a **Rough/Fuzzy granular reasoning layer** to
classify uncertain attacker behaviour and generate context-aware deceptive responses.

> **Core research question:** Can granular reasoning improve uncertain attacker-behaviour /
> TTP classification and adaptive deception in a neuro-symbolic honeypot?

## Status

| Phase | Window | State |
|---|---|---|
| 1 — Knowledge graph | Oct (W1–3) | 🚧 1.1 ✅ · 1.2 ✅ · 1.4 ✅ · 1.3 next |
| 2 — Granular layer | W4–5 | ⏳ |
| 3 — Reasoning engine | W6–7 | ⏳ |
| 4 — Evaluation | W8–10 | ⏳ |

**Done so far:** ATT&CK v19.2 parsed (697 active techniques) · Neo4j graph loaded
(1,813 nodes / 14,157 rels) · Atomic Red Team dataset built (1,878 records, 344 techniques).

See [`docs/design/roadmap.md`](docs/design/roadmap.md) for the full task list and cut-lines.

## Layout

```
src/gnsr/       package, one subpackage per phase (kg, granular, reasoning, honeypot, eval)
scripts/        numbered CLI entry points (run one chunk at a time)
tests/          pytest
data/raw/       GITIGNORED — STIX bundle, Atomic Red Team, models
data/processed/ committed evidence artifacts (small JSON/CSV)
reports/        human-readable per-task verification reports
docs/design/    roadmap + decision log
```

## Quickstart

```bash
PY="C:/Users/asus/.workbuddy-ai/binaries/python/envs/default/Scripts/python.exe"
"$PY" -m pip install -r requirements.txt

# Task 1.1 — fetch the pinned ATT&CK STIX bundle, then parse it
"$PY" scripts/01_fetch_attack.py
"$PY" scripts/02_parse_attack.py
"$PY" scripts/03_verify_task_1_1.py     # verification gate
```

## Conventions

- Python 3.13 (managed venv). Paths contain spaces → always use `pathlib`.
- Open every file with `encoding="utf-8"`.
- The ATT&CK release is **pinned** in `src/gnsr/common/config.py`; never reference `master` in code.
- Each task produces an artifact in `data/processed/` or `reports/` and must pass a gate before the next task starts.
