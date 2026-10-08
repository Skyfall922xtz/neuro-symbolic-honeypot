#!/usr/bin/env bash
# ============================================================================
# Bonsai 2 27B (ternary PTQ1_0) — llama-server launcher
# ----------------------------------------------------------------------------
# Repo : prism-ml/Ternary-Bonsai-2-27B-gguf  (quant: PTQ1_0, ~5.95 GB)
# Engine: PrismML-Eng/llama.cpp fork, build prism-b10754 (Q1_0 kernel support)
#
# Hardware target: RTX 4060 Laptop (8 GiB VRAM) + Ryzen 9 7940H (8C/16T) + 16 GB RAM
#
# WHY THIS SCRIPT IS NOT A ONE-LINER:
#   The "obvious" config  -ngl 99 -fa on -c 105000  does NOT fit on 8 GiB.
#   Measured from the GGUF metadata (qwen35 = Qwen3.8 hybrid attention):
#       64 blocks, full_attention_interval=4  ->  16 full-attn + 48 linear/SSM
#       4 KV heads, key_len=256, value_len=256
#       => 64 KiB of KV per token (f16)  =>  6.41 GiB at 105k tokens
#   weights 5.95 GB + KV 6.41 GiB = 12.36 GiB  vs  8 GiB card  =>  OOM.
#
#   `-ngl 99` must therefore be lowered (CPU spill) or the context reduced.
#   Tier A below is the closest faithful version of the requested config.
# ============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

MODEL="$PROJECT_ROOT/data/raw/models/Ternary-Bonsai-2-27B-PTQ1_0.gguf"
MMPROJ="$PROJECT_ROOT/data/raw/models/Ternary-Bonsai-2-27B-mmproj-Q8_0.gguf"
SERVER="$PROJECT_ROOT/bin/llama-server.exe"
HOST="${HOST:-127.0.0.1}"
PORT="${PORT:-8080}"

# sampling — mirrors BOTH your requested values and the GGUF's baked-in defaults
# (general.sampling.temp=1.0, top_k=20, top_p=0.95)
TEMP=1.0
TOP_P=0.95
TOP_K=20
MIN_P=0.05

# --- preflight ---------------------------------------------------------------
[[ -f "$MODEL"  ]] || { echo "ERROR: model not found: $MODEL"  >&2; exit 1; }
[[ -x "$SERVER" ]] || { echo "ERROR: server not found: $SERVER" >&2; exit 1; }
[[ -f "$MMPROJ" ]] || { echo "ERROR: vision tower not found: $MMPROJ" >&2; exit 1; }

# KV dtype: q8_0 halves KV vs f16 with negligible quality loss.
# Override with KVTYPE=f16 for maximum fidelity on short contexts.
KV="${KVTYPE:-q8_0}"

# Default to B. Tier A (105k) needs 12.36 GiB with f16 KV / 9.15 GiB with q8_0 KV
# against an 8 GiB card -> OOM. Only pick A deliberately, and only with q8_0 KV.
TIER="${TIER:-B}"

case "$TIER" in
  # ---------------------------------------------------------------------------
  # Tier A — 105k context, KV q8_0, partial GPU offload.  ** NOT THE DEFAULT **
  # WARNING: as written this tier OOMs on an 8 GiB card. -ngl 99 -c 105000 needs
  #   12.36 GiB with f16 KV (6.41 GiB KV + 5.95 GB weights) or 9.15 GiB with q8_0
  #   KV — both over budget. Dropping to 43/64 GPU layers is what makes it fit at
  #   all, and even then expect single-digit tok/s. Use Tier B unless you have
  #   proven you need 105k of context.
  # ---------------------------------------------------------------------------
  A)
    NGL=43; CTX=105000
    EXTRA=(--flash-attn on)
    ;;
  # ---------------------------------------------------------------------------
  # Tier B — everything on the GPU at a context that genuinely fits.
  # Use this for the Phase 3 Reasoner unless you have proven you need 105k.
  #   ctx 32768, KV q8_0 = 1.0 GiB  +  weights 5.95 GB  =  6.95 GiB
  # ---------------------------------------------------------------------------
  B)
    NGL=99; CTX=32768
    EXTRA=(--flash-attn on)
    ;;
  # ---------------------------------------------------------------------------
  # Tier C — CPU-only (no CUDA). Slower, but the whole machine is available.
  # Requires ~8-9 GB of free system RAM at this context.
  # ---------------------------------------------------------------------------
  C)
    NGL=0; CTX=16384
    EXTRA=()
    ;;
  *) echo "ERROR: TIER must be A, B or C (got '$TIER')" >&2; exit 1 ;;
esac

# NOTE ON OUTPUT LIMIT (from the model's KNOWN_ISSUES.md):
#   The model reasons before answering and the reasoning counts against the
#   output budget. With a small -n it emits EMPTY or truncated replies.
#   Always give -n 16384+ (the API `max_tokens`), and prefer
#   reasoning_effort: "medium" to keep thinking short.
NPREDICT="${NPREDICT:-16384}"

echo "=== Bonsai 2 27B (PTQ1_0) ==="
echo "  tier      : $TIER"
echo "  model     : $(basename "$MODEL")"
echo "  server    : $(basename "$SERVER")"
echo "  context   : $CTX"
echo "  gpu layers: $NGL / 64"
echo "  KV dtype  : $KV"
echo "  vision    : $(basename "$MMPROJ")"
echo "  endpoint  : http://$HOST:$PORT"
echo

exec "$SERVER" \
  -m "$MODEL" \
  --mmproj "$MMPROJ" \
  -ngl "$NGL" \
  --flash-attn on \
  -c "$CTX" \
  -n "$NPREDICT" \
  -ctk "$KV" -ctv "$KV" \
  --temp "$TEMP" --top-p "$TOP_P" --top-k "$TOP_K" --min-p "$MIN_P" \
  --host "$HOST" --port "$PORT"