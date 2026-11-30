# Granular Neuro-Symbolic Reasoning for Adaptive Honeypots

An adaptive SSH honeypot that combines a MITRE ATT&CK knowledge graph, a local small language model (SLM), and rough/fuzzy granular reasoning to classify uncertain attacker behaviour and select deceptive responses.

**Repository:** https://github.com/Skyfall922xtz/neuro-symbolic-honeypot

**Software DOI:** [10.5281/zenodo.24561249](https://doi.org/10.5281/zenodo.24561249) (concept DOI, always resolves to the latest version; current release v1.0.1)

## What it does

- Builds a Neo4j graph from MITRE ATT&CK v19.2 and a BGE-M3 semantic index over 697 techniques.
- Represents observations as rough/fuzzy granules and scores candidate techniques with possibility and consensus rules.
- Selects deception actions from the resulting uncertainty estimate.
- Renders replies through canned, copy, or generative responders and evaluates their fidelity.

Model weights are not distributed. Place a compatible GGUF model under `data/raw/models/` and configure it in `src/gnsr/common/config.py`.

## Current findings

The 398-observation classification replay and the 416-record calibration study are separate analyses.

| Question | Result | Scope |
|---|---|---|
| Which classifier is strongest? | Semantic retrieval reaches 22.9% top-1 versus 11.1% for the granular layer. The paired technique-cluster difference is 0.1181, with a 95% interval of 0.0485 to 0.1830. | 398-observation replay; conditional on the test-informed semantic index. |
| Does granular reasoning improve calibration? | Consensus reaches expected calibration error (ECE) 0.0364 with 409/416 nonempty rows; possibility reaches 0.2358 with 288/416 rows. The 6.5x ratio is coverage-dependent. | Nested TUNE/VALID/TEST selection with a separate floor for each rule. |
| Does adaptive deception help? | Mean dwell rises from 3.6719 to 4.5178 turns and completion from 0.1344 to 0.2174. | Scripted survival model, not an adaptive human adversary. |
| Is the fidelity instrument valid? | The local 3B judge detects only 1/21 implausible replies. The static-minus-copy difference is 4.93 percentage points, but no cluster-adjusted interval is available. | Descriptive only; no fidelity improvement is claimed. |
| Does deployment matter? | The same process fingerprinted as Windows on a general-purpose host and as Linux from a dedicated Linux address. | Application-level fidelity cannot replace kernel control. |

The earlier oracle-ceiling claim is withdrawn. The current first-tactic proxy receives the true technique and is an oracle only relative to its own tactic mapping.

## Status

Phases 1-6 are complete, including the live adversarial program. The sanitized v1.0.0 release recorded **849 passed / 32 skipped**; a separate local run without optional Ollama checks recorded **847 passed / 34 skipped**.

The README is the front page. Detailed methods, negative results, development history, and the current-results addendum are in [`reports/final_report.md`](reports/final_report.md). The frozen gate record is in [`reports/gate_matrix.md`](reports/gate_matrix.md).

## Quickstart

Requirements: Python 3.13, Docker, and Git Bash for the Atomic Red Team fetch script. Ollama is optional for deterministic tests.

```bash
python -m pip install -r requirements.txt

# Fetch pinned ATT&CK data and Atomic Red Team metadata.
bash scripts/00_fetch_atomics.sh
PYTHONPATH=src python scripts/01_fetch_attack.py
PYTHONPATH=src python scripts/02_parse_attack.py
PYTHONPATH=src python scripts/07_build_behavior_dataset.py
PYTHONPATH=src python scripts/09_build_embeddings.py

# Load and query the knowledge graph.
docker compose -f docker/docker-compose.neo4j.yml up -d
PYTHONPATH=src python scripts/04_load_graph.py
PYTHONPATH=src python scripts/05_run_queries.py

# Run the test suite and provenance audit.
PYTHONPATH=src python -m pytest tests/ -q
PYTHONPATH=src python scripts/92_report_number_audit.py --fail-on-unmarked
```

The provenance audit resolves every report marker against the processed artifacts and fails on unresolved values or unmarked decimals. Continuous integration (CI) runs the test suite and number audit on Python 3.13.

### Live rig

Run only on a private lab network. The dashboard and SSH service do not listen until started.

```bash
GNSR_MAX_LLM_CALLS_PER_SESSION=0 PYTHONPATH=src python scripts/48_live_dashboard_demo.py \
  --ssh-host 192.168.198.1 --ssh-port 2222 \
  --dashboard-host 127.0.0.1 --dashboard-port 8765 \
  --host-key "$HOME/.ssh/gnsr_honeypot_host" \
  --authorized-keys "$HOME/.ssh/gnsr_honeypot_authorized_keys" \
  --allow-client 192.168.198.128 --allow-private-bind \
  --max-turns 200
```

`--slm` enables advisory ranking. `--slm-planner` gives the decision role to the model and can run without advisory ranking.

## Layout

```text
src/gnsr/          package and evaluation modules
agents/            out-of-process adversaries
scripts/           data, evaluation, and verification entry points
tests/             pytest suite
data/raw/          gitignored ATT&CK, Atomic Red Team, and model files
data/processed/    committed aggregate evidence artifacts
reports/           report, gate matrix, and generated figures
.github/workflows/  CI configuration
```

## Limitations

- The corpus is a curated attack catalogue, not captured traffic.
- The replay is scripted and the survival model is not an adaptive human adversary.
- Granular reasoning does not beat semantic retrieval on point classification.
- The timing channel remains open, and the adaptation is detectable by design.
- Tested 3B and 8B planners used fewer deception mechanisms than the deterministic policy.
- Fidelity results are descriptive because per-session verdicts are unavailable.
- Packaging remains incomplete: no `pyproject.toml`, application Dockerfile, SECURITY, or CONTRIBUTING file.

## Citation and licence

Cite the software using [`CITATION.cff`](CITATION.cff) and the Zenodo DOI above. The original code is Apache-2.0; see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).

MITRE ATT&CK data and Atomic Red Team derivatives retain their upstream terms. Atomic Red Team is fetched as metadata only. No model weights are distributed.

`src/gnsr/honeypot/live_session.py` contains a synthetic SSH private key used as honeypot bait. Secret scanners may flag it, but its decoded body is `synthetic-key-not-usable-anywhere`.
