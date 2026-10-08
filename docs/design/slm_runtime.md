# SLM runtime notes — Bonsai 2 27B (ternary PTQ1_0)

Companion to `docs/design/models.md`. That file states the drop-in policy; this one records
the measured facts for the exact artifact we downloaded.

**Status:** model downloaded (5,946,648,928 bytes) and runtime staged. **Server is launched on
Tier B** (all layers on GPU, 32k context) — Tier A is the OOM config and is **not** used.

## Artifact

| Field | Value |
|---|---|
| Repo | `prism-ml/Ternary-Bonsai-2-27B-gguf` |
| Quant | `PTQ1_0` (1.72 bits/weight) |
| **Exact filename** | **`Ternary-Bonsai-2-27B-PTQ1_0.gguf`** |
| Size | 5.95 GB |
| Drop-in path | `data/raw/models/Ternary-Bonsai-2-27B-PTQ1_0.gguf` |
| Gated | No |

Filename kept verbatim (no renaming) so the ran quant stays identifiable, per `models.md`.

### Why PTQ1_0 and not the alternatives

| Quant | Size | Note |
|---|---|---|
| `PTQ1_0` | **5.95 GB** | the requested build — ternary weights, true 1.72 bpw |
| `PQ2_0` | 7.21 GB | **avoid** — known load-time segfault on AVX-512 CPUs |
| `F16` | 53.81 GB | reference quality, far too large here |

From the model's `KNOWN_ISSUES.md`: the PQ2_0 crash affects AMD Zen 4 / Zen 5 (AVX-512).
This machine is a **Ryzen 9 7940H = Zen 4**, so `PTQ1_0` was the correct choice — it is not
listed among the crashing quants.

## Runtime

Two pieces are required. The vanilla llama.cpp build **cannot load this model** — the
`Q1_0` / ternary kernels exist only in the PrismML fork.

| Piece | Source | Local path |
|---|---|---|
| Engine | `PrismML-Eng/llama.cpp` release `prism-b10754-2459f68` | `bin/` |
| CUDA runtime | same release, `cudart-...-cuda-13.3-x64.zip` | `bin/` |

Verified locally:

```
version: 0.2.0-dev (build 10754, commit 2459f68b5)
built with MSVC 19.44.35229.0 for Windows AMD64
```

CUDA libs (`cublas64_13.dll`, `cublasLt64_13.dll`, `cudart64_13.dll`) are bundled in `bin/`.
Local driver is 617.42 / CUDA UMD 13.4, which is ≥ the 13.3 runtime shipped.

> The pre-existing `C:\Users\asus\.docker\bin\inference\llama-server.exe`
> (build `ac4cdde`, July) is **not** usable here — too old to know the ternary quant types.

> **Download pitfall:** the Xet backend stalled the transfer (CPU 0 %, frozen near 1.9 GB).
> `HF_HUB_DISABLE_XET=1` resumes it cleanly. The script/one-liner should set that env var.

## Hardware

| Component | Spec |
|---|---|
| GPU | RTX 4060 Laptop, **8188 MiB (~8 GiB)** VRAM |
| CPU | AMD Ryzen 9 7940H — 8 cores / 16 threads (Zen 4, AVX-512) |
| RAM | 16.3 GB total |
| Driver | 617.42, CUDA UMD 13.4 |

## Context window: the 105k target does not fit

Architecture parsed directly from the GGUF metadata (arch `qwen35` = Qwen3.8 hybrid attention):

```
block_count             = 64
full_attention_interval = 4      -> 16 full-attention + 48 linear/SSM layers (75% linear)
attention.head_count_kv = 4
attention.key_length    = 256
attention.value_length  = 256
context_length (native) = 262144
```

Only the 16 full-attention layers hold KV. Memory per token:

```
16 layers x (4x256 K + 4x256 V) x 2 bytes = 65,536 B = 64 KiB/token
```

| Context | KV f16 | KV q8_0 | weights + KV f16 | Verdict on 8 GiB |
|---|---|---|---|---|
| 8,192 | 0.50 G | 0.25 G | 6.45 G | fits |
| 32,768 | 2.00 G | 1.00 G | 7.95 G | only with q8_0 KV |
| 65,536 | 4.00 G | 2.00 G | 9.95 G | over |
| **105,000** | **6.41 G** | **3.20 G** | **12.36 G** | **over by 4.4 G** |
| 262,144 | 16.00 G | 8.00 G | 21.95 G | far over |

Weights alone are 5.95 GB = **74 % of the card**.

**Conclusion.** The requested `-ngl 99 -c 105000` needs ≈12.4 GiB (f16 KV) or 9.15 GiB
(q8_0 KV) against an 8 GiB card — it will OOM. Two honest options:

- **Keep 105k** → lower `-ngl` (≈43/64 layers on GPU), rest on CPU. Works, but expect
  single-digit tok/s. Fine for offline batch reasoning.
- **Keep all layers on GPU** → cap context near **32k** (q8_0 KV). Recommended default for
  the Phase 3 Reasoner.

Practical maxima with everything on the GPU: **~22k (f16 KV)** or **~44k (q8_0 KV)**,
reserving 0.7 GiB headroom.

## Launch

```bash
scripts/slm/start_bonsai.sh            # Tier B (default): all layers on GPU, 32k context
TIER=A scripts/slm/start_bonsai.sh     # Tier A: 105k — OOMs at -ngl 99; only for offline batch
TIER=C scripts/slm/start_bonsai.sh     # Tier C: CPU-only, 16k context
```

> **Do not run Tier A with `-ngl 99`.** `-ngl 99 -fa on -c 105000` needs **12.36 GiB** with
> f16 KV (or 9.15 GiB with q8_0 KV) against an 8 GiB card — it OOMs. Tier A as shipped drops
> to 43/64 GPU layers, which is the only way 105k fits at all, and it runs at single-digit
> tok/s. **Tier B is the default and the correct choice for the Phase 3 Reasoner.**

| Tier | `-ngl` | `-c` | KV | Fit |
|---|---|---|---|---|
| A | 43 | 105000 | q8_0 | partial CPU offload; OOMs if `-ngl 99` |
| **B (default)** | **99** | **32768** | **q8_0** | **fully on GPU — 6.95 GiB** |
| C | 0 | 16384 | q8_0 | CPU only |

Sampling (the requested values and the GGUF's own baked-in defaults agree):
`--temp 1.0 --top-p 0.95 --top-k 20 --min-p 0.05`

The script also adds `-n 16384`. **Required, not optional** — per `KNOWN_ISSUES.md` the model
reasons before answering and that reasoning counts against the output budget, so a small `-n`
yields empty or truncated replies. API equivalent: `max_tokens >= 16384`, and prefer
`reasoning_effort: "medium"`.

## Integration notes for the Reasoner

Worth defending against in `src/gnsr/reasoning/reasoner.py`:

1. **Exactly one system message, first.** Two, or a non-leading one → HTTP 500. Merge multiple
   system prompts into one leading message.
2. **Tool calls.** Malformed/looping tool calls are a known open model limitation; a tool call
   with empty `arguments` must send `"{}"` or the server 500s.
3. **`reasoning_effort`.** `"high"` → HTTP 500. Use `"xhigh"` (default) or `"medium"`.
4. **Prompt-cache misses in tool loops.** Don't echo reasoning back into later turns.
5. Metadata `general.name` reads `"Hf"` (cosmetic model-card bug) — don't key logic off it.

Server exposes an OpenAI-compatible API at `http://127.0.0.1:8080` (`/v1/chat/completions`).
The script defaults to `127.0.0.1`; set `HOST=0.0.0.0` to expose on the LAN.

## Measured performance (Tier B, RTX 4060 Laptop 8 GiB)

Measured from the server log on 2026-10-09, not estimated:

| Stage | Measured |
|---|---|
| Model load | **9.6 s** to `model loaded` / `listening` |
| Prompt processing | **~6.5-7.6 tok/s** (361 tokens took 55.7 s) |
| Token generation | **~3.9-4.0 tok/s** (steady across 800+ tokens) |
| Slots | 4 (`n_ctx_slot = 32768`, unified KV) |

**Consequence for Phase 3.** A full `max_tokens = 16384` reply would take roughly **1 hour**.
The `max_tokens >= 16384` rule is a *ceiling*, not a target — it exists because this model
reasons before answering and that reasoning counts against the output budget, so a small
budget can return empty content. In practice the reasoner must be driven with a bounded
budget and the returned content checked, not assumed. Prompt processing is the surprise:
it is nearly as slow as generation, so **long prompts are expensive** and the candidate list
handed to the model should stay short.

This also means the SLM cannot sit in the interactive path of a live honeypot; it is an
offline / batched component. Phase 4 must measure its latency as a first-class metric.

### End-to-end call measured (Task 3.3 probe, `scripts/28_slm_probe.py`)

One real ranking call over an 8-technique granular candidate set, thinking disabled via
`chat_template_kwargs: {"enable_thinking": false}`, `max_tokens = 512`:

| Field | Value |
|---|---|
| Wall time | **432 s** for one command (~1.2 tok/s effective, incl. prompt processing) |
| Output | valid JSON, parsed correctly |
| Top pick | `T1105` "Ingress Tool Transfer" at confidence 0.95 |
| Agreement | matches the granular layer's own top candidate |

So **one command costs ~7 minutes of SLM time.** For a session of 10 commands that is over an
hour. This is the single most important operational constraint on the architecture and must be
stated plainly in the write-up rather than discovered during evaluation.

Earlier probes at `max_tokens = 2048` and `16384` both exceeded the client's 300 s read timeout,
confirming the budget/ceiling distinction above.

## Vision

The vision tower ships separately (`Ternary-Bonsai-2-27B-mmproj-Q8_0.gguf`, 0.63 GB; BF16 is
0.93 GB). **Not downloaded** — the Phase 3 Reasoner is text-only, so it isn't needed. Add later
with `--mmproj` if screenshot analysis is required.