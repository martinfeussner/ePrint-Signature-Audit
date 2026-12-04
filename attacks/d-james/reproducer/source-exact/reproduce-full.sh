#!/usr/bin/env bash
set -euo pipefail

HERE=$(cd -- "$(dirname -- "$0")" && pwd -P)
MAGMA_BIN=${MAGMA_BIN:-magma}
TEMP_ROOT=${TMPDIR:-${TEMP:-${TMP:-.}}}

if (( $# > 1 )); then
  printf 'usage: %s [retained-output-directory]\n' "$0" >&2
  exit 2
fi
if (( $# == 1 )); then
  WORK=$1
  if [[ -e "$WORK" ]]; then
    printf 'refusing to replace existing work directory: %s\n' "$WORK" >&2
    exit 2
  fi
else
  if [[ ! -d "$TEMP_ROOT" || ! -w "$TEMP_ROOT" ]]; then
    printf 'temporary root is not a writable directory: %s\n' "$TEMP_ROOT" >&2
    exit 2
  fi
  WORK=$(mktemp -d "$TEMP_ROOT/djames-source-full.XXXXXX")
  cleanup() {
    rm -rf -- "$WORK"
  }
  trap cleanup EXIT HUP INT TERM
fi
command -v "$MAGMA_BIN" >/dev/null
mkdir -p "$WORK/recovery"

python3 -B "$HERE/prepare_magma_inputs.py" \
  "$HERE/public-attacker-input.json" \
  "$WORK/public-data.m" \
  "$WORK/recovery/pencil-data.m"

(
  cd "$WORK/recovery"
  "$MAGMA_BIN" "$HERE/recovery/interp-D1.m"
  "$MAGMA_BIN" "$HERE/recovery/interp-D2.m"
  "$MAGMA_BIN" "$HERE/recovery/interp-D3.m"
  "$MAGMA_BIN" "$HERE/recovery/solve-resultants.m"
)

(
  cd "$WORK"
  "$MAGMA_BIN" "$HERE/post-recovery-signer.m"
)

python3 -B "$HERE/verify.py" \
  --public-input "$HERE/public-attacker-input.json" \
  --attack-results "$WORK/attack-results.txt" \
  --output "$WORK/source-verification.json"
cmp "$WORK/source-verification.json" "$HERE/reference-output.json"
printf 'PASS: full public recovery and unchanged-source fresh forgery reproduced in %s\n' "$WORK"
