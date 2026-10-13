# Appendix A — Reproducing the numbers

Every number in this book is produced by a script in the repository and guarded by a gate.
This appendix is the map. The repository's rule is *derive, do not maintain*: if you change a
component, you regenerate its artifacts and re-run its gates; nothing is edited by hand.

### The environment

| component | where it runs | how |
|---|---|---|
| knowledge graph | Neo4j in Docker (`gnsr-neo4j`) | `docker/docker-compose.neo4j.yml`, ATT&CK v19.2 pinned |
| embeddings + local models | Ollama on the host (`127.0.0.1:11434`) | `bge-m3` for retrieval; the abliterated Qwen for rendering |
| the honeypot (SSH) | the host, `192.168.198.1:2222` (RFC1918 lab network) | `scripts/48_live_dashboard_demo.py --allow-client <guest> --allow-private-bind --max-turns 200` |
| the operator dashboard | the host, `127.0.0.1:8765` | same launcher; loopback-only, SSE, read-only |
| the attacker | the ParrotOS guest at `192.168.198.128` | `ssh -tt -p 2222 -i ~/.ssh/gnsr_honeypot_client honeypot@192.168.198.1`, or `deploy/demo/session_driver.py` |
| the memory layer | OpenViking in Docker | `viking://resources/gnsr-honeypot/` |

Two topology facts that cost time when forgotten: the honeypot runs on the **host** and the
attacker connects **from the guest** (never the reverse); and `ssh host 'cmd'` is the exec
path — every engagement must hold one session (Chapter 13).

### The headline numbers, and how to re-derive each

| number | command | gate |
|---|---|---|
| ATT&CK parse + graph (697·1,813·14,157) | `scripts/01_fetch_attack.py`, `02_build_graph.py` … | 29/29, 14/14 |
| dataset + frozen split (1,878·344·1462/416) | `scripts/13_build_dataset.py` (Task 1.4) | 14/14 |
| granules, purity, γ | `scripts/20`–`24` (Tasks 2.0–2.4) | 12/17/9/12/11 |
| calibration (ECE 0.022 vs 0.632) | `scripts/49_calibration_study.py` | 29/29 |
| closed-loop dwell/persistence (5.57·4.52·7.84·27.3%) | `scripts/45_closed_loop.py` → `data/processed/closed_loop.json` | 38/38 |
| deception metrics | `scripts/57_deception_study.py` | 43/43 |
| fingerprinting resistance (1.000, 43 probes) | `scripts/58_verify_task_4_13.py` and successors | 47/30/40/64/76/33/71 |
| Cowrie baselines (0% vs 60%) | `scripts/51`, `55` (Docker: `gnsr-cowrie-baseline`, `gnsr-cowrie-adaptive`) | 27/27, 24/24 |
| renderer latency/refusal/DoW | `scripts/70_verify_p1_renderer.py` (warms up first) | 16→19/19 |
| generative coverage (72.4→98.0%) | `scripts/74_generative_audit.py`, `75_verify_generative_render.py` | 75-verify |
| LLM adversary + judge calibration | `scripts/79_llm_adversary_experiment.py`, `81/82/83` | 17/17, 20/23 |
| engagement reproductions | `scripts/repro_capstone_findings.py`, `repro_round4_findings.py` | in-process |
| full suite | `PYTHONPATH=src pytest tests -q` | 754 passed |

### The opt-ins

| variable | effect |
|---|---|
| `GNSR_GENERATIVE=0` | canned-only renderer (generative is the default on purpose) |
| `GNSR_RENDERER=0` | deterministic tests; no model calls |
| `OLLAMA_JUDGE_MODEL=...` | calibrated fidelity judge for the fidelity channel (default: local 3B, recorded unfit) |
| `--slm` | adds the small chat model as a ranking arm (measured: ~3 s/command, no improvement; off by default) |
| `--operator-telemetry` | prints the defender's `[intent]`/`[posture]` lines to the *client* terminal; **off by default** — they are the operator's window into the attacker's view of the engine |

### This document

The handbook itself is a repository artifact: `docs/handbook/part*.md` are the source;
`scripts/86_build_handbook.py` renders the book (Times New Roman body, Courier code,
reportlab; deterministic, offline). Rebuild with:

```
python scripts/86_build_handbook.py --out <path>.pdf
```

As with everything else in this project, the book is a derived artifact: the prose claims
what the gates claim, and if a gate changes its mind, the book is regenerated — not edited
around it.
