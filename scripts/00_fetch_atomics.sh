#!/usr/bin/env bash
# ============================================================================
# Fetch Atomic Red Team — YAML METADATA ONLY
# ----------------------------------------------------------------------------
# Atomic Red Team ships two very different things in the same tree:
#
#   atomics/T####/T####.yaml   the test definition: executor, command string,
#                              supported_platforms, elevation_required  <- WE READ THIS
#   atomics/T####/src/*        the actual attack payloads: .exe .dll .ps1 .bat
#                              .c .cpp .cs .go ...                      <- WE NEVER READ
#
# The payloads exist so you can EXECUTE the test in a lab and check whether your
# detection fires. This project never executes anything: the command STRING is the
# observation, and the payload's path inside that string is the feature. So we only
# need the YAML.
#
# Measured on this repo: 1,321 tracked files = 360 YAML + 961 payload/other
# (63 .dll, 43 .exe, 31 .ps1, 31 .bat, 45 .c, 24 .cpp, 16 .cs, 15 .sh, 13 .go, ...)
#
# WHY THIS MATTERS BEYOND SIZE
#   Windows Defender correctly quarantines those payloads, which DELETES them from
#   the working tree and made the pipeline depend on a GitHub-raw recovery fallback.
#   A metadata-only checkout puts nothing malicious on disk, so Defender stays quiet
#   and the fetch becomes fully offline-reproducible. It is more secure, not less.
#
#   DO NOT instead disable real-time protection or exclude the project folder.
#   That would leave 43 .exe and 63 .dll unmonitored.
#
# Result: 58 MB instead of 418 MB, 360 files, 0 payloads.
# ============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
RAW="$PROJECT_ROOT/data/raw"
DEST="$RAW/atomic-red-team"
REPO="https://github.com/redcanaryco/atomic-red-team.git"

mkdir -p "$RAW"

if [[ -e "$DEST" ]]; then
  echo "[fetch] removing existing clone at $DEST"
  rm -rf "$DEST"
fi

echo "[fetch] sparse-cloning metadata only..."
git clone --depth 1 --filter=blob:none --sparse "$REPO" "$DEST"

echo "[fetch] restricting working tree to atomics/**/*.yaml"
git -C "$DEST" sparse-checkout set --no-cone 'atomics/**/*.yaml'

N_FILES=$(find "$DEST/atomics" -type f | wc -l | tr -d ' ')
N_PAYLOAD=$(find "$DEST/atomics" -type f ! -name '*.yaml' | wc -l | tr -d ' ')
N_TECH=$(find "$DEST/atomics" -name 'T*.yaml' -path '*/T*/*' | wc -l | tr -d ' ')
SHA=$(git -C "$DEST" rev-parse HEAD)

echo "[fetch] files materialised : $N_FILES"
echo "[fetch] payload files       : $N_PAYLOAD  (must be 0)"
echo "[fetch] technique YAMLs     : $N_TECH"
echo "[fetch] clone SHA           : $SHA"
echo "[fetch] size                : $(du -sh "$DEST" | cut -f1)"

if [[ "$N_PAYLOAD" != "0" ]]; then
  echo "[fetch] ERROR: payloads were materialised; sparse pattern is wrong" >&2
  exit 1
fi
echo "[fetch] OK — metadata only. Next: python scripts/07_build_behavior_dataset.py"
