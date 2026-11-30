#!/usr/bin/env bash
set -euo pipefail

script_dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
attack_dir="$(dirname -- "$script_dir")"
support_dir="$script_dir/author-full"

commit="b312e41b069857209eb680c156692bb5d2b456b4"
tree="caa8cd22b7df5d6e4698d6628b07ea4e8e23d451"
archive_sha="cb878b43b81d614eedc45b6053a490b325b92537b0064df406a13cbcfb6362bd"
lock_sha="f8f9e7f716c62d5021e68350bcb7736290239a6b06cf15b647236e304a40c46e"
lrs_verify_sha="16a7d55ca2ccb07d6561cf28da77d6bc741ffbdcd4ac0c379b6c9d423cb1f7c9"
sma_verify_sha="943f294e507d3505e725817c5c15f1494594a572ea976ac9e8cab97e9c926811"
cc_verify_sha="e503d6ad83f8329066c1c3cc6bc0471e12a572f5052f15609ce89444ebc477ba"
link_sha="70f18e65aaf61d4c494ec40fc057da3fb0f687e218bd0936e16bd69673afb9fa"
constraints_sha="56e6336027f616a418738a7fc352b1b10026548e26858799c7c44f208249a3d2"
witness_sha="38f0b268686cfed4b767fae36300cc48b3ca6d2a09c47c38bba21cba723f60c4"

for command in git cargo rustc sha256sum mktemp; do
  command -v "$command" >/dev/null 2>&1 || {
    echo "missing required command: $command" >&2
    exit 2
  }
done

if [[ "${LRS_ALLOW_TOOLCHAIN_DRIFT:-0}" != "1" ]]; then
  [[ "$(rustc --version)" == "rustc 1.82.0 (f6e511eec 2024-10-15)" ]] || {
    echo "exact reproduction requires rustc 1.82.0; set LRS_ALLOW_TOOLCHAIN_DRIFT=1 to test another version" >&2
    exit 2
  }
  [[ "$(cargo --version)" == "cargo 1.82.0 (8f40fc59f 2024-08-21)" ]] || {
    echo "exact reproduction requires cargo 1.82.0; set LRS_ALLOW_TOOLCHAIN_DRIFT=1 to test another version" >&2
    exit 2
  }
fi

base_tmp="${TMPDIR:-${XDG_CACHE_HOME:-$attack_dir/.cache}/tmp}"
mkdir -p "$base_tmp"
work_dir="$(mktemp -d "$base_tmp/constant-size-lrs-author-full.XXXXXX")"
cleanup() {
  if [[ "${LRS_KEEP_WORKDIR:-0}" == "1" ]]; then
    echo "retained work directory: $work_dir" >&2
  else
    rm -rf -- "$work_dir"
  fi
}
trap cleanup EXIT

source_repo="${LRS_AUTHOR_SOURCE:-https://github.com/TuZhengzhou/lrs-v2.git}"
source_dir="$work_dir/lrs-v2"
git clone --no-checkout "$source_repo" "$source_dir"
git -C "$source_dir" checkout --detach "$commit"

[[ "$(git -C "$source_dir" rev-parse HEAD)" == "$commit" ]]
[[ "$(git -C "$source_dir" rev-parse HEAD^{tree})" == "$tree" ]]
actual_archive_sha="$(git -C "$source_dir" archive "$commit" | sha256sum | cut -d' ' -f1)"
[[ "$actual_archive_sha" == "$archive_sha" ]] || {
  echo "author git-archive hash mismatch" >&2
  exit 1
}

check_sha() {
  local expected="$1"
  local path="$2"
  local actual
  actual="$(sha256sum "$path" | cut -d' ' -f1)"
  if [[ "$actual" != "$expected" ]]; then
    echo "hash mismatch: $path" >&2
    echo "expected $expected" >&2
    echo "actual   $actual" >&2
    exit 1
  fi
}

check_sha "$lock_sha" "$source_dir/Cargo.lock"
check_sha "$lrs_verify_sha" "$source_dir/src/lrs/verify.rs"
check_sha "$sma_verify_sha" "$source_dir/src/sma/verifier.rs"
check_sha "$cc_verify_sha" "$source_dir/src/cc/verifier.rs"
check_sha "$link_sha" "$source_dir/src/link/snark.rs"
check_sha "$constraints_sha" "$source_dir/circoms/lrs/lrs_constraints.json"
check_sha "$witness_sha" "$source_dir/circoms/lrs/lrs_js/witness.wtns.json"

git -C "$source_dir" apply "$support_dir/Cargo.toml.patch"
install -m 0644 "$support_dir/lrs_pair_swap_independent.rs" \
  "$source_dir/src/bin/lrs_pair_swap_independent.rs"
install -m 0644 "$support_dir/lrs_honest_full_row.rs" \
  "$source_dir/src/bin/lrs_honest_full_row.rs"

changed="$(git -C "$source_dir" diff --name-only)"
[[ "$changed" == "Cargo.toml" ]] || {
  echo "unexpected tracked source delta: $changed" >&2
  exit 1
}

export RAYON_NUM_THREADS=1
export CARGO_TARGET_DIR="$work_dir/cargo-target"
cargo_args=(build --release --locked --bin lrs_pair_swap_independent --bin lrs_honest_full_row)
if [[ "${LRS_CARGO_OFFLINE:-0}" == "1" ]]; then
  cargo_args+=(--offline)
fi

(
  cd "$source_dir"
  cargo "${cargo_args[@]}"
)

pool="$attack_dir/evidence/public-evidence.json"
attack_log="$work_dir/attack.stdout.txt"
honest_log="$work_dir/honest.stdout.txt"

(
  cd "$source_dir"
  "$CARGO_TARGET_DIR/release/lrs_pair_swap_independent" "$pool"
) | tee "$attack_log"

(
  cd "$source_dir"
  "$CARGO_TARGET_DIR/release/lrs_honest_full_row" "$pool"
) | tee "$honest_log"

grep -Fx 'INDEPENDENT_AUTHOR_FULL_VERIFIER_ATTACK=PASS' "$attack_log" >/dev/null
grep -Fx 'SIGNING_QUERIES=0' "$attack_log" >/dev/null
grep -Fx 'ATTACK_BINARY_SIGN_INVOCATIONS=0' "$attack_log" >/dev/null
grep -Fx 'FORGED_FRESH_MESSAGE_ACCEPT=true' "$attack_log" >/dev/null
grep -Fx 'CHANGED_MESSAGE_ACCEPT=false' "$attack_log" >/dev/null
grep -Fx 'POST_TRANSCRIPT_RING_MUTATION_ACCEPT=false' "$attack_log" >/dev/null
grep -Fx 'OUTSIDE_PHI_ABSENT=true' "$attack_log" >/dev/null
grep -Fx 'RING_IS_KGO_PERMUTATION=true' "$attack_log" >/dev/null
grep -Fx 'COMPLETE_TYPED_SIGNATURE_CONSTRUCTED=true' "$attack_log" >/dev/null
grep -Fx 'HONEST_FULL_ROW_BASELINE=PASS' "$honest_log" >/dev/null

echo "AUTHOR_FULL_REPRODUCTION=PASS"
