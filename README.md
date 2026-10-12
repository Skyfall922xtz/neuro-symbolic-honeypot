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
| 1 — Knowledge graph | Oct (W1–3) | ✅ **complete** (1.1 ✅ · 1.2 ✅ · 1.3 ✅ · 1.4 ✅) |
| 2 — Granular layer | W4–5 | ✅ **complete** (2.0 ✅ · 2.1 ✅ · 2.2 ✅ · 2.3 ✅ · 2.4 ✅) |
| 3 — Reasoning engine | W6–7 | ✅ **complete** (3.1 ✅ · 3.2 ✅ · 3.3 ✅ · 3.4 ✅) |
| 4 — Evaluation | W8–10 | ✅ **complete** (4.0 ✅ · 4.1 ✅ · 4.2 ✅ · 4.3 ✅ · 4.4 ✅ · 4.5 ✅) |

**Phase 1 results:** ATT&CK v19.2 parsed (697 active techniques) · Neo4j graph
(1,813 nodes / 14,157 rels) · semantic index over 697 techniques (bge-m3, 1024-d) ·
Atomic Red Team dataset (1,878 records / 344 techniques, frozen train/test split).

**Phase 2 (so far):** Rough Set core implemented (indiscernibility, lower/upper
approximation, boundary, gamma, reducts, core). Smoke test on 60 real records gives
gamma(C,D) = 0.45 — genuine ambiguity, so the thesis premise is not vacuous.
Observation representation coarsens `primary_binary` (565 values) into 13 behavioural
families, cutting singleton granules from 18.7% to ~0.05% of records. Behavioural
granules span a multi-granularity lattice (13 → 815 granules, purity 0.24 → 0.81);
88% of ambiguous granules span multiple ATT&CK tactics. Rough/fuzzy approximations use the
rough membership function as the fuzzy degree; variable-precision beta-sweep shrinks the
boundary region from 6,750 to 579 records. Attribute reduction is **not viable** — the full
9-attribute set is required (verified by exhaustive subset enumeration).

**SLM:** drop the GGUF into `data/raw/models/` — see [`docs/design/models.md`](docs/design/models.md).

**Phase 4 (so far):** a deterministic replay harness over 253 scripted sessions / 398
observations, with a static baseline floor of top-1 2.0%. A **foundation audit**
(`scripts/38_audit_foundation.py`, 37/37) closed four gaps that would have made the
ablation unsound — most importantly that arms were being compared at *unequal candidate
budgets* and *unequal label spaces*. At **matched budgets** the foundation smoke already
overturns the earlier headline: semantic retrieval beats the granular layer at every
budget (@5: 43.5% closed vs 26.6%), so granular reasoning must be argued on *what it
represents*, not on containment. See [`reports/foundation_audit.md`](reports/foundation_audit.md).

The **full ablation** (`scripts/40_run_ablation.py`, gate 48/48) confirms it at scale and
adds the SLM arms the user asked for — online `llama3.2:3b` over the full replay, offline
`Ternary-Bonsai-27B` on a deterministic subsample, both memoised to committed caches:

| arm (closed vocab, 398 obs) | top-1 | containment@5 | latency |
|---|---|---|---|
| A static | 2.0% | 9.6% | 0 ms |
| **S semantic** | **23.1%** | **43.5%** | 3 ms |
| D rough-fuzzy granular | 11.1% | 26.6% | 5 ms |
| RF+KG symbolic re-rank | 10.8% | 26.4% | 5 ms |
| FULL-online (3B) | 10.6% | 24.4% | 4972 ms |

The 3B re-ranker **does not improve on the granular layer** and costs ~1000× the latency;
the 27B shows a positive signal but only on an 18-observation subsample, so it is reported
as a direction, not a result. Along the way a **parser bug corrupted a whole arm** (23% of
the 3B's replies were silently truncated by a repeated JSON key) — fixed, with the raw
replies now cached. See [`reports/task_4_3_report.md`](reports/task_4_3_report.md).

**Closed loop (Task 4.4)** — the task that actually tests "adaptive". Replay is an open loop,
so a deterministic attacker now **reacts** to each response: its suspicion rises when the
honeypot's action targets the wrong behaviour and falls when it targets the right one. Every
controller runs the *same* classifier, so only the response policy varies:

| controller | dwell (turns) | completed | coherent |
|---|---|---|---|
| static | 3.17 | 2.0% | 3.2% |
| fixed stall | 3.00 | 0.0% | 0.0% |
| **granular adaptive** | **3.94** | **14.2%** | **17.0%** |
| oracle (upper bound) | 5.58 | 42.3% | 47.4% |

The adaptive policy holds the attacker **+0.78 turns** longer than static and reaches **71% of
the oracle ceiling** — robust across all 12 dynamics settings, including with the repeat
penalty switched off. This is the project's first positive result. See
[`reports/task_4_4_report.md`](reports/task_4_4_report.md).

**Metrics consolidation (Task 4.5)** ties every evaluation number into one authoritative
table — accuracy, macro/micro P/R/F1, matched-budget recall@K, ambiguity/boundary coverage,
dwell time, intelligence yield, TTPs/session, latency and overhead — and states the honest
trade plainly: semantic retrieval is the better *classifier*; the granular layer earns its
place through a defensible candidate set and the adaptive dwell-time gain, at ~2× the latency
for ~48% of semantic's accuracy. See
[`reports/task_4_5_report.md`](reports/task_4_5_report.md) and
[`data/processed/metrics_consolidated.json`](data/processed/metrics_consolidated.json).

**Phase 5 (the renderer, and the fidelity instrument).** The P1 renderer sits *behind* the
inference layer — granular decides, the LLM phrases — so copy-mode rendering is
decision-preserving: **exactly 0.0** across 11 metrics with the script-follower, and still
0.0 with a deterministic reply-reader. At the joint P2/P3 experiment (`scripts/79`, gate
17/17) an LLM adversary that *reads* made that null a **bound** rather than an identity
(every closed-loop delta under a quarter turn), and generative mode took advertised-binary
coverage **72.4% → 98.0%** while moving nothing measurable.

**Task 5.5 then found the fidelity channel was blind, not underpowered.** Task 5.4 reported
the canned-vs-rendered fidelity gap (6.9% vs 5.8%) as below the instrument's resolution,
needing ~3,881 replies/arm. Asked about six replies *no real host can produce* — a tripled
`whoami`, a success message for `true` — the 3B judge answered `plausible=true` to all six.
On a **67-item labelled benchmark** (`data/processed/fidelity_benchmark.json`; 46 positives
captured from the real surface, 21 negatives across 12 defect classes) the judges score:

| judge | sensitivity | specificity | balanced acc. | missed fabrications |
|---|---|---|---|---|
| local 3B (default, offline) | **0.10** | 0.98 | **0.54** | **19/21** |
| `gpt-oss:120b-cloud` | 0.95 | 0.81 | 0.88 | 1/21 |
| `nemotron-3-super:cloud` | 0.90 | 0.88 | 0.89 | 2/21 |

The default judge is *below the 68.7% majority-class floor* — worse than a constant — so the
old null was two readings of a near-constant and more replies could never have fixed it. The
judge is now a **separate role with its own prompt and model knob** (`OLLAMA_JUDGE_MODEL`),
and the gate records the default's weakness rather than hiding it. See
[`reports/task_5_5_fidelity_judge.md`](reports/task_5_5_fidelity_judge.md).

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

# --- Phase 1 pipeline (each step has a pass/fail gate) ---
"$PY" scripts/01_fetch_attack.py          # download pinned ATT&CK STIX 2.1 bundle
"$PY" scripts/02_parse_attack.py          # parse -> data/processed/*.json
"$PY" scripts/03_verify_task_1_1.py       # gate 1.1

docker compose -f docker/docker-compose.neo4j.yml up -d
"$PY" scripts/04_load_graph.py            # load into Neo4j
"$PY" scripts/05_run_queries.py           # named Cypher queries
"$PY" scripts/06_verify_task_1_2.py       # gate 1.2

bash scripts/00_fetch_atomics.sh            # Atomic Red Team, YAML metadata only (58 MB)
"$PY" scripts/07_build_behavior_dataset.py  # -> behaviour CSV (1,878 rows / 344 techniques)
"$PY" scripts/08_verify_task_1_4.py         # gate 1.4

"$PY" scripts/09_build_embeddings.py      # bge-m3 semantic index
"$PY" scripts/10_semantic_search.py "dump credentials from memory"
"$PY" scripts/11_verify_task_1_3.py       # gate 1.3

# --- Phase 5: the fidelity instrument (Task 5.5) ---
"$PY" scripts/81_build_fidelity_benchmark.py                    # the labelled standard
"$PY" scripts/82_fidelity_judge_calibration.py --repeats 3      # score candidate judges
"$PY" scripts/83_verify_fidelity_judge.py                       # the sensitivity-floor gate

"$PY" -m pytest tests/ -q                 # full suite
```

> **The fidelity judge is a separate role with its own model.** The default (local 3B)
> does **not** clear the sensitivity floor and the gate says so — a run that needs a
> calibrated fidelity channel sets `OLLAMA_JUDGE_MODEL` explicitly. See
> [`docs/design/models.md`](docs/design/models.md) for the measured numbers.

> **Atomic Red Team is fetched metadata-only.** The upstream repo ships 961 real attack
> payloads (`.exe`, `.dll`, `.ps1`, `.bat`, …) alongside the 360 YAML test definitions we
> actually read. `scripts/00_fetch_atomics.sh` uses a sparse checkout so nothing malicious
> is written to disk. Do **not** disable Defender or exclude the project folder to work
> around the remaining detections — see the note in `src/gnsr/dataset/atomic_red_team.py`.

## Conventions

- Python 3.13 (managed venv). Paths contain spaces → always use `pathlib`.
- Open every file with `encoding="utf-8"`.
- The ATT&CK release is **pinned** in `src/gnsr/common/config.py`; never reference `master` in code.
- Each task produces an artifact in `data/processed/` or `reports/` and must pass a gate before the next task starts.
