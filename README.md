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
| 1 — Knowledge graph | W1–3 | ✅ **complete** (1.1–1.4) |
| 2 — Granular layer | W4–5 | ✅ **complete** (2.0–2.4) |
| 3 — Reasoning engine | W6–7 | ✅ **complete** (3.1–3.4) |
| 4 — Evaluation & the deception surface | W8–10 | ✅ **complete** (4.0–4.21; surface FROZEN) |
| 5 — Contribution (inference layer, rendering behind it) | W10+ | 🔶 **in progress** (5.1–5.5 delivered) |

**Where the research question now stands.** The original question — *can granular reasoning
improve uncertain TTP classification and adaptive deception?* — splits into three channels, and
each has a different, measured answer:

- **Classification.** The granular layer loses to semantic retrieval as a point classifier
  (top-1 11.1% vs 23.1% at matched budgets), but **wins on uncertainty representation**: the
  similarity-weighted consensus of the same layer reaches **ECE 0.022** (Brier 0.115 vs 0.518)
  where the max-product possibility is not a probability at all (ECE 0.632). The aggregation
  choice matters more than anything else measured (Task 4.7).
- **Adaptive deception.** The adaptive controller's advantage over static/stall is real *within
  its simulation* (below), and its strongest result is **deception persistence**: the share of
  sessions reaching a high-impact action goes **0% (fixed/stall) → 27.3% (adaptive) → 40.3%
  (tactic-coherence adaptive)**. That separates the controllers absolutely where dwell time only
  separates them ~1.8×.
- **Fidelity / fingerprinting.** The semantic surface is **closed and frozen** (36 command + 5
  transport probes, resistance 1.000, live-validated over SSH). The **timing channel is open and
  measured** — the adaptive engine shows a disk penalty of ~0.09 ms, i.e. `cat /usr/bin/bash`
  costs the same as `whoami`, because classification does not care how much I/O a command implies.
  The **fidelity channel is only now calibrated** (§ Task 5.5 below); its earlier reading is void.

> **A withdrawn claim, stated up front.** An earlier version of this README reported that the
> adaptive policy "reaches **71% of the oracle ceiling**". **That claim is withdrawn.** The Task 4.4
> oracle is handed `row["binary_family"]` — the same observable field the honeypot reads — and the
> catalogue holds one action per family, so "coherent with the observed family" and "coherent with
> the true family" are the **same computation**. Dwell time therefore measures whether a policy
> *uses the observable family*, not whether reasoning helps. Under a non-circular **tactic**
> coherence the oracle becomes a real ceiling (7.84 turns vs the adaptive controller's 4.52), and
> the "+X% of oracle" framing is replaced by that honest gap. The dwell-time comparison itself
> stands *within its defined simulation*. See [`docs/design/roadmap.md`](docs/design/roadmap.md)
> (decision log) and Task 4.6/4.8 below.

**Phase 1 results:** ATT&CK v19.2 parsed (697 active techniques) · Neo4j graph
(1,813 nodes / 14,157 rels) · semantic index over 697 techniques (bge-m3, 1024-d) ·
Atomic Red Team dataset (1,878 records / 344 techniques, frozen train/test split).

**Phase 2 results:** Rough Set core implemented (indiscernibility, lower/upper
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

**Phase 4, part 1 — the classification ablation (Tasks 4.0–4.5).** A deterministic replay
harness over 253 scripted sessions / 398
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
| oracle (circular — see below) | 5.58 | 42.3% | 47.4% |

The adaptive policy holds the attacker **+0.78 turns** longer than static, robust across all 12
dynamics settings including with the repeat penalty switched off. See
[`reports/task_4_4_report.md`](reports/task_4_4_report.md).

> **Correction — the oracle row is circular and the "71% of ceiling" reading is withdrawn.**
> Tasks 4.6/4.8 found the oracle is handed `row["binary_family"]`, the same observable field the
> honeypot reads, and the catalogue has one action per family — so the oracle row above is the
> same computation as the adaptive one, not an upper bound. After the live-path repair (Task 4.6)
> the adaptive controller actually **matches** the circular oracle (5.57 vs 5.58); the honest
> comparison uses **tactic coherence** instead, where the oracle is a real ceiling at **7.84
> turns against the adaptive controller's 4.52** — a **+3.32-turn gap** attributable to
> classification error, with the adaptive arm at **58%** of it and still beating static (4.52 vs
> 3.67) and stall (3.00) in all 12 sensitivity settings. **Dwell time is reported within its
> defined simulation only.**

**Metrics consolidation (Task 4.5)** ties every evaluation number into one authoritative
table — accuracy, macro/micro P/R/F1, matched-budget recall@K, ambiguity/boundary coverage,
dwell time, intelligence yield, TTPs/session, latency and overhead — and states the honest
trade plainly: semantic retrieval is the better *classifier*; the granular layer earns its
place through a defensible candidate set and the adaptive dwell-time gain, at ~2× the latency
for ~48% of semantic's accuracy. See
[`reports/task_4_5_report.md`](reports/task_4_5_report.md) and
[`data/processed/metrics_consolidated.json`](data/processed/metrics_consolidated.json).

**Uncertainty calibration (Task 4.7)** — Task 4.3 measured a *point* classifier, and on those the
granular layer loses. But the scope's claim is about *representing uncertainty*, so this task asked
whether the stated confidence means anything (reliability/ECE/MCE, Brier, risk–coverage with AURC,
selective accuracy, on the frozen TEST split, n=416). **This is the first clean positive result for
the granular layer:** the max-product **possibility** is not a probability (mean confidence 0.760
against 12.7% accuracy, **ECE 0.632** — Π(A) ≥ P(A) by construction), but the **same layer's
similarity-weighted consensus** is **ECE 0.022**, Brier 0.115 vs 0.518, *and* slightly better at
top-1. The consensus is not degenerate (lowest confidence bin 7.2% accurate, highest 57.9%;
risk–coverage falls 0.429 → 0.147). **The aggregation choice matters more than anything else
measured.** See [`reports/task_4_7_calibration.md`](reports/task_4_7_calibration.md).

**The deception surface (Tasks 4.13–4.21).** The project had measured classification for four
phases without ever asking whether the decoy is *recognisable*. It was. A transport-agnostic probe
suite now covers **36 command probes + 5 transport probes**, grown task by task as the surface was
fixed; both responders fire **0/36** and resistance is **1.000**, live-validated over real SSH
(62-command transcript committed as evidence). Two probe conventions were earned: **an instrument
that can only report bad news is not a measurement** (every gate carries a control it must still
catch), and **a single-command probe cannot see a contradiction** (four defects found only by a
multi-step chain are now probes). The headline outcomes:

- **Deception persistence separates the controllers absolutely** — high-impact action reached:
  **0.0% fixed and stall → 27.3% adaptive → 40.3% under tactic coherence**, where dwell time
  separates them only ~1.8×. The cleanest positive result the adaptive policy has, and
  inexpressible in the scope's original metric set.
- **Honest non-results, reported not dropped:** TTP entropy is ~5.38 bits for *every* controller
  (a property of the frozen corpus, not the policy); interaction depth is uniformly ~1.4–1.5
  commands/session (bounded by the replay repertoire); cost asymmetry reports the defender side
  only and **declares the attacker model absent rather than fabricating a ratio**.
- **Timing is the one channel a probe suite structurally cannot cover** (a probe inspects a reply;
  latency is not in the reply). `src/gnsr/eval/timing.py` reports `disk_penalty_ms` (a *difference*,
  so constant transport cost cancels), `floor_ms` (transport-safe: a transport can only make a
  reply slower) and `cv`. Measured: the static surface answers `find /` in **7.6 µs** (impossible —
  a whole-tree walk cannot beat its own syscalls), and the adaptive engine's **penalty is 0.09 ms**,
  i.e. `cat /usr/bin/bash` costs the same as `whoami`. **The semantic channel is closed; the timing
  channel is open and measured.** The mitigation is deliberately *not* implemented (jitter makes it
  slower, not right, and breaks offline determinism).

The surface is **FROZEN** (Task 4.21) under a stated stopping rule: two independent blind AI
attackers produced no new critical/high findings, and the remaining items are documented residuals
(binary sizes, `cat` of a binary, a lean `/etc`, the exit-status heuristic, guest-side timing
ratio, `MAX_SESSIONS=2`).

**Phase 5 (the renderer, and the fidelity instrument).** The P1 renderer sits *behind* the
inference layer — granular decides, the LLM phrases — so copy-mode rendering is
decision-preserving: **exactly 0.0** across 11 metrics with the script-follower, and still
0.0 with a deterministic reply-reader. At the joint P2/P3 experiment (`scripts/79`, gate
17/17) an LLM adversary that *reads* made that null a **bound** rather than an identity
(every closed-loop delta under a quarter turn), and generative mode — which **ships ON by
default** (`GENERATIVE_DEFAULT = "1"`; the alternative to composing a reply for an advertised
tool is *silence*, itself unproducible output) — took advertised-binary coverage
**72.4% → 98.0%** while moving nothing measurable.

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

## Limitations (stated, not buried)

- **The oracle-ceiling claim is withdrawn.** The Task 4.4 oracle is circular — it reads the same
  observable `binary_family` the honeypot reads. Dwell time is reported **within its defined
  simulation only**; the causal comparison is the tactic-coherence gap (+3.32 turns).
- **Dwell-time deltas below ~1 turn are not claims in either direction.** The same `llm_canned`
  arm measured dwell 5.95 under one prompt and 7.15 under a reworded one — arm deltas that small
  are prompt-sensitive, not results.
- **The fidelity comparison has not been re-run.** Task 5.4's 6.9% vs 5.8% was produced by a
  judge with measured sensitivity 0.10, so it is void. The channel is calibrated now; the
  canned-vs-rendered question is still open.
- **The timing channel is open.** The adaptive engine's disk penalty is ~0.09 ms; a mitigation is
  deliberately not implemented.
- **The attacker is a replay, not a real adversary.** Phase 4 evaluated a deterministic attacker
  and latterly a local 3B reply-reader; the joint Project 2/3 run with a real agent is not done.
  The replay repertoire bounds interaction depth (~1.4–1.5 commands/session).
- **TTP entropy does not discriminate** on this corpus (~5.38 bits for every controller), so it is
  reported as a corpus property, not a policy result.
- **Documented surface residuals:** binary sizes are small (4–28 KB band), `cat` of a binary emits
  a hex dump, `/etc` is consistent but lean, the exit-status heuristic is approximate, and
  concurrency (`MAX_SESSIONS=2`) is untested.
- **Open-source packaging is absent** — no LICENSE, `pyproject.toml`, CI, Docker, SECURITY,
  CONTRIBUTING or CITATION yet.

See [`docs/design/roadmap.md`](docs/design/roadmap.md) for the full task list, decision log and cut-lines.

## Layout

```
src/gnsr/       package, one subpackage per phase (kg, granular, reasoning, honeypot, eval)
agents/         out-of-process adversaries on the JSON wire (reply_reader, llm_reader)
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

# --- Phase 4: deception surface + timing (examples) ---
"$PY" scripts/57_deception_study.py       # dwell / yield / entropy / persistence / cost
"$PY" scripts/58_verify_task_4_13.py      # gate 4.13 (probe suite both ways)

# --- Phase 5: renderer + fidelity instrument (Task 5.5) ---
"$PY" scripts/81_build_fidelity_benchmark.py                    # the labelled standard
"$PY" scripts/82_fidelity_judge_calibration.py --repeats 3      # score candidate judges
"$PY" scripts/83_verify_fidelity_judge.py                       # the sensitivity-floor gate

# Full suite — note PYTHONPATH: the package is not pip-installed
PYTHONPATH=src "$PY" -m pytest tests/ -q
```

> **The fidelity judge is a separate role with its own model.** The default (local 3B)
> does **not** clear the sensitivity floor and the gate says so — a run that needs a
> calibrated fidelity channel sets `OLLAMA_JUDGE_MODEL` explicitly (e.g.
> `OLLAMA_JUDGE_MODEL=gpt-oss:120b-cloud`). See
> [`docs/design/models.md`](docs/design/models.md) for the measured numbers.

> **Generative render mode ships ON** (`GENERATIVE_DEFAULT = "1"`). Set `GNSR_GENERATIVE=0` to
> restore the canned-only surface, which reproduces every pre-5.2 coverage number exactly.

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
- `tests/` is not pip-installed — run it with `PYTHONPATH=src`, or the explicit `sys.path`
  insert the test files use. A bare `pytest` from the repo root also tries to collect the
  vendored test tree under `data/raw/atomic-red-team-full/`; scope to `tests/`.
