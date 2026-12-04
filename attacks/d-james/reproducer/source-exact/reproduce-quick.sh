#!/usr/bin/env bash
set -euo pipefail

HERE=$(cd -- "$(dirname -- "$0")" && pwd -P)
cd "$HERE"

TEMP_ROOT=${TMPDIR:-${TEMP:-${TMP:-.}}}
if [[ ! -d "$TEMP_ROOT" || ! -w "$TEMP_ROOT" ]]; then
  printf 'temporary root is not a writable directory: %s\n' "$TEMP_ROOT" >&2
  exit 2
fi
WORK=$(mktemp -d "$TEMP_ROOT/djames-source-quick.XXXXXX")
cleanup() {
  rm -rf -- "$WORK"
}
trap cleanup EXIT HUP INT TERM

python3 -B verify.py --output "$WORK/quick-result.json"
cmp "$WORK/quick-result.json" reference-output.json
printf '%s\n' "PASS: unchanged cited-source verifier accepts the fresh forgery and rejects all controls"
