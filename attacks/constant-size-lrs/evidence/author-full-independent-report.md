# Independent reproduction: Constant-Size LRS author-verifier endpoint

Date: `2026-11-30`  
Target: exact ePrint `2025/1174` revision 2, BN254 `n=m=1024`  
Verdict: **PASS_INDEPENDENT_REPRODUCTION__AUTHOR_FULL_VERIFIER_ENDPOINT_VALID**

## Executive result

A clean detached clone of author commit
`b312e41b069857209eb680c156692bb5d2b456b4` (tree
`caa8cd22b7df5d6e4698d6628b07ea4e8e23d451`) independently reproduced the
candidate attack with a different fresh KGO pool and transcript.

The attacker-only binary fixed the 254 public nonbinary coefficient pairs
before the base SMA challenges, oriented the public pairs after `delta_phi`
was known, and exactly cancelled the unavailable degree-`n+1` coefficient. It
then constructed concrete BN254 SMA/KZG, ccGro16, and CPlink objects and placed
them in the author's complete typed `Signature<Bn254>` object. The unchanged
author verifier accepted on the fresh attack message.

The result satisfies the requested endpoint:

- signing queries: `0`;
- fresh-message author-verifier acceptance: `true`;
- changed-message acceptance: `false`;
- post-transcript ring-mutation acceptance: `false`;
- attacker `phi` absent from the terminal ring: `true`;
- terminal ring an exact permutation of all 1,024 KGO outputs: `true`;
- nonzero and nonbinary coefficient support: `254` / `254`;
- unoriented missing coefficient zero: `false`;
- accepted missing coefficient zero: `true`; and
- pair swaps selected by the canonical residue: `132`.

## Fresh KGO boundary

The one-shot generator used a new ephemeral 256-bit seed and the pinned public
BabyJubJub/MiMC91 KGO reference. It retained only the seed commitment, a
member-secret-vector commitment, and public `(x,y,phi)` rows. The seed and all
1,024 member secrets were discarded without export.

- fresh pool SHA-256:
  `c16712666f17f7be998da455c03e9f7b82ac1583583e7f2db02f2897e7095dde`;
- fresh seed commitment:
  `e2bd69616fda9ae3415ef7e0a597e8f073ed17e0c604b1474ad1a7fffa27456a`;
- prior primary seed commitment:
  `94401a0e83e9d2638a1584395200c043f3bc305e2dc6c2b196e49c1f2cccddcb`;
- public reference SHA-256:
  `1d5425eaa0b6b972305a68a2af37fddd966b94e8dc1486127d5a3ea0249902d3`;
- valid curve/MiMC rows: `1024`; and
- unique `phi` values: `1024`.

The new pool differs from both the prior fresh pool
(`5089ce19819991ec3b457caf09e5b17fe656ca68a1f813255fbec97c93ca2694`)
and the published retained pool
(`465e1c4273312f9a4937d3d08b12ca9e09e2117aebe1e8e4d5146a33f939e0a4`).

## Source integrity

The clone began clean at the exact pinned commit/tree. Its final author-tree
delta is limited to `Cargo.toml` declarations plus two experiment binaries:

- `src/bin/lrs_pair_swap_independent.rs`, SHA-256
  `93c1b2023b5b4f004ca281ef34847e4a31a7479c43fbfb8a8058ecfce6427e56`;
- `src/bin/lrs_honest_full_row.rs`, SHA-256
  `ca5ea22d5de0d8d41c4cce17985db390872ae8540fe714d0610ebb8271fb24cd`.

Every other tracked author file is unchanged. In particular, clean-upstream
byte comparison passed for:

| Component | SHA-256 | Byte-identical |
|---|---|---:|
| complete LRS verifier `src/lrs/verify.rs` | `16a7d55ca2ccb07d6561cf28da77d6bc741ffbdcd4ac0c379b6c9d423cb1f7c9` | yes |
| SMA verifier `src/sma/verifier.rs` | `943f294e507d3505e725817c5c15f1494594a572ea976ac9e8cab97e9c926811` | yes |
| ccGro16 verifier `src/cc/verifier.rs` | `e503d6ad83f8329066c1c3cc6bc0471e12a572f5052f15609ce89444ebc477ba` | yes |
| CPlink implementation `src/link/snark.rs` | `70f18e65aaf61d4c494ec40fc057da3fb0f687e218bd0936e16bd69673afb9fa` | yes |
| `Cargo.lock` | `f8f9e7f716c62d5021e68350bcb7736290239a6b06cf15b647236e304a40c46e` | yes |

The supplied candidate source remains unchanged at SHA-256
`d6ac220c4510e90ac03e81895f0c740f984a799b490a449bd9a01d1dc6476d6c`.
The public repository remained clean at corrective commit
`9a7805d189451de92fb8b59a054a28e15f37a704`, tree
`1fd16c7b5ffe3df576389860356ef92eaf8f3b3a`.

## Concrete proof objects and ordinary verification

The accepted object inventory, serialized only to measure/hash the typed
components, was:

| Object | Compressed bytes |
|---|---:|
| SMA/KZG proof | 320 |
| ccGro16 proof | 224 |
| CPlink proof | 64 |
| combined typed components recorded by the harness | 832 |

The combined typed-component digest was
`8d2f0cbca209effa7e52b85c501f87c2f445be18e30b10d935f70852a499cda4`.
The positive path called the unchanged complete
`lrs_v2::lrs::verify::verify` entrypoint and returned `true`. Each negative
control reached the unchanged SMA verifier, whose assertion panic was caught
and mapped to `false`; exactly two expected panic diagnostics are present.

These byte counts are an internal inventory, not a signature wire encoding.

## Honest baseline and the zero-query claim

The honest full-row diagnostic passed, but it does not affect the attack's
zero-query classification:

1. the attacker-only binary ran first;
2. its source contains no import or call of the author signing algorithm;
3. it receives only the public CRS/proving keys, the attacker-owned valid
   circuit fixture, and public KGO values;
4. the honest diagnostic is a different binary and a later separate process;
5. it signs a distinct message; and
6. it exports only its Boolean acceptance result, not a signature object.

The diagnostic's one local signing invocation is therefore a stack-health
measurement, not a signing-oracle output available to the attack. Even if the
author's deterministic test setup recreates the same public parameters across
the two processes, no signature crosses the process or API boundary, and the
diagnostic occurs after the completed attack. The attack remains a
zero-signing-query fresh-message forgery.

## Toolchain and measurements

The evidence-bearing build used the author-pinned exact toolchain:

- `rustc 1.82.0 (f6e511eec 2024-10-15)`;
- `cargo 1.82.0 (8f40fc59f 2024-08-21)`;
- `--release --locked --offline`;
- unique temp child:
  `/data/tmp/ePrintAudit/tmp/lrs-independent-20261130-RGHDSV`.

| Operation | Exit | Wall time | Peak RSS | Workers |
|---|---:|---:|---:|---:|
| fresh KGO generation | 0 | 40.54 s | 21,504 KiB | 1 process |
| exact Rust 1.82 build | 0 | 69.39 s | 766,300 KiB | compiler build |
| attacker-only endpoint | 0 | 1.16 s | 18,856 KiB | 1 Rayon thread |
| separate honest diagnostic | 0 | 1.07 s | 18,852 KiB | 1 Rayon thread |

The attack program measured `0.521237` seconds for proof construction and
`1.156650` seconds total.

Two preflight build failures are retained but are not evidence-bearing: system
Rust 1.75 stopped at a locked-dependency MSRV check, and Rust 1.85 stopped
because its unrelated offline cache lacked one pinned crate. Neither produced
a binary or ran a cryptographic check.

## Qualifications

1. The author repository has no complete signature byte codec/parser. This is
   acceptance of a complete typed `Signature<Bn254>` by the unchanged author
   verifier, not a 687-byte wire-format claim.
2. The outside witness is the repository's valid circuit fixture, treated as
   an attacker-owned key. No ring-member secret is known, exported, or used.
3. This is one fresh full-parameter reproduction. The broader all-instance
   claim rests on the direct field-residue decomposition, subject to the
   already identified negligible challenge degeneracies, rather than an
   empirical multi-key success-rate claim.
4. This report clears only the independent-reproduction gate. It does not
   perform final attack-history review, Publication Review, public promotion,
   author contact, or any mutation of the public repository.

## Evidence

- machine-readable manifest: `EVIDENCE_MANIFEST.json`, SHA-256
  `18d88313ba0b3ba3f93ccbafccf42245244ab4e20df03f759376f6ab1bd762e9`;
- independent validator: `VALIDATION.txt`, SHA-256
  `5b2b95a9a3f0e207ec5dad144083b83780390ac9c9ab0f3b95552cf17d12921d`;
- attack stdout: `evidence/attack.stdout.txt`, SHA-256
  `d1cfaffb6d2737719a0563de694341ecd4d4098ac77aca91893e7159b00134c4`;
- attack timing: `evidence/attack.time.txt`, SHA-256
  `db713568b3675e8a51782885eaba2eb752e474608ba3a6126e8a47b6e46a9807`;
- honest stdout: `evidence/honest.stdout.txt`, SHA-256
  `a675386feb7dd9d361d691acc37b94bbe734ba4669060edbc585235f905f3fd8`;
- honest timing: `evidence/honest.time.txt`, SHA-256
  `698d2b87e726c8c169ab12b0d655d1e26a1821b02392236ef094eed1590ef9de`;
- exact commands: `COMMANDS.txt`; and
- prospective source/input seal: `PROSPECTIVE_INPUTS.sha256` (all entries
  replay successfully).

No authors were contacted, and no signing-oracle output was used by the
attack.
