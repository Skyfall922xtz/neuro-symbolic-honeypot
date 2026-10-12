# Model drop-in location

**Put the SLM here:**

```
data/raw/models/
```

Full path:

```
C:\School\Projects\Granular Neuro-Symbolic Reasoning for Adaptive Honeypots\data\raw\models\
```

## Model roles (and which model is allowed to be which)

The project uses models in **separate roles**, and they are not interchangeable. Each one
has its own knob, and each one's competence is *measured* rather than assumed.

| role | knob | default | measured? |
|---|---|---|---|
| adversary (chooses commands, reports `belief`) | `OLLAMA_ADVERSARY_MODEL` | local 3B | Task 5.4 — deterministic, hermetic, prompt-sensitive |
| **fidelity judge** (would a real host have produced this reply?) | `OLLAMA_JUDGE_MODEL` | local 3B | **Task 5.5 — local 3B sensitivity 0.10, i.e. UNUSABLE as a judge** |

**The default judge does not work and this is stated, not hidden.** Measured against
`data/processed/fidelity_benchmark.json` (67 items), the local 3B flags **2 of 21**
fabrications — balanced accuracy 0.54, below the 68.7% majority-class floor. A run that
needs a *calibrated* fidelity channel must opt in:

```bash
# 0.90 sensitivity, 0.81 specificity, ~1.4 s/item
OLLAMA_JUDGE_MODEL=gpt-oss:120b-cloud python scripts/79_llm_adversary_experiment.py
# 0.90 sensitivity, 0.88 specificity, ~3.5 s/item
OLLAMA_JUDGE_MODEL=nemotron-3-super:cloud python scripts/79_llm_adversary_experiment.py
```

A cloud judge makes the fidelity channel network-dependent, which is a change in the
project's posture — deliberately **not** the default, and recorded in the roadmap's
decision log. The reply-reading adversary keeps the local 3B either way, so a session
always runs without a network.

**A cloud judge's score is a distribution, not a number.** Re-ran in three sittings,
`gpt-oss:120b-cloud` gave sensitivity 0.95, then 0.76, then 0.90/0.90/0.90 across three
back-to-back runs. Always report the measured range (`scripts/82 --repeats 3`) alongside
the point estimate.

## Rules

- **Format: GGUF** (llama.cpp). This is the only format the Phase 3 `Reasoner` will load.
- **Filename:** keep the original name from the download, e.g. `Bonsai-2-Qwen-7B-Q4_K_M.gguf`.
  Do not rename to something generic — we need to know which quant we ran.
- **Quant:** prefer `Q4_K_M` (~4.5 GB for 7B) — your RTX 4060 has 8 GB VRAM, and
  `bge-m3` embeddings also need headroom.
- **Do NOT commit it.** `data/raw/` is gitignored, so this is automatic — just don't
  move it into `data/processed/`.

## After you drop it in

Tell me the **exact filename**, and I'll wire it into the `Reasoner` interface
(`src/gnsr/reasoning/reasoner.py`). Phase 3 is not blocked until then — Phases 1–2
need no LLM, and I'll build against a stub so the pipeline is testable either way.
