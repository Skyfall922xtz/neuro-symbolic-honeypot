#!/usr/bin/env bash
# ============================================================================
# Fetch Atomic Red Team — FULL clone, payloads included (OPT-IN)
# ----------------------------------------------------------------------------
# Use this ONLY when you actually intend to EXECUTE the tests, e.g.
#   * a live demo for the write-up ("we ran technique X and the honeypot
#     classified it as Y"), or
#   * Project #3, where the model is the adversary and needs real tooling.
#
# The normal pipeline does NOT need this. scripts/00_fetch_atomics.sh fetches the
# YAML metadata only (58 MB, no payloads) and that is what the committed pipeline
# and every gate use. Keeping the payloads out of the default clone is why
# Windows Defender stays quiet.
#
# WHY A SEPARATE DIRECTORY
#   Cloning the payloads into `data/raw/atomic-red-team` would mean adding a
#   Defender exclusion for the directory the *pipeline* depends on. Cloning them
#   into `data/raw/atomic-red-team-full` instead keeps the exclusion scoped to
#   the folder you deliberately opted into, and leaves the pipeline's data
#   directory scanned.
#
# SCOPE WARNING
#   An exclusion means Defender will not scan that folder. Atomic Red Team ships
#   working attack payloads (43 .exe, 63 .dll, 31 .ps1, 31 .bat, ...). Anything
#   else that ever lands in the excluded folder is also unscanned. Never exclude
#   the project root or all of data/raw/.
# ============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
RAW="$PROJECT_ROOT/data/raw"
DEST="$RAW/atomic-red-team-full"
REPO="https://github.com/redcanaryco/atomic-red-team.git"

mkdir -p "$RAW"

if [[ -e "$DEST" ]]; then
  echo "[fetch-full] removing existing clone at $DEST"
  rm -rf "$DEST"
fi

echo "[fetch-full] full clone (payloads included)..."
git clone --depth 1 "$REPO" "$DEST"

echo "[fetch-full] files        : $(find "$DEST/atomics" -type f | wc -l | tr -d ' ')"
echo "[fetch-full] payloads     : $(find "$DEST/atomics" -type f ! -name '*.yaml' | wc -l | tr -d ' ')"
echo "[fetch-full] SHA          : $(git -C "$DEST" rev-parse HEAD)"
echo "[fetch-full] size         : $(du -sh "$DEST" | cut -f1)"
echo
echo "[fetch-full] Directory to exclude from Defender (scoped to this clone only):"
echo "             $DEST"
echo
echo "[fetch-full] Add the exclusion from an ADMIN PowerShell with:"
echo "             Add-MpPreference -ExclusionPath '$DEST'"
echo "[fetch-full] Do NOT exclude the project root or data/raw/ as a whole."
