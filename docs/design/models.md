# Model drop-in location

**Put the SLM here:**

```
data/raw/models/
```

Full path:

```
C:\School\Projects\Granular Neuro-Symbolic Reasoning for Adaptive Honeypots\data\raw\models\
```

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
