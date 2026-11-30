# Hostile adversarial review: Constant-Size LRS full author-verifier endpoint

Date: `2026-11-30`  
Role: charter-mandated adversarial reviewer  
Target: ePrint `2025/1174`, revision 2, BN254 `n=m=1024`  
Candidate source SHA-256: `d6ac220c4510e90ac03e81895f0c740f984a799b490a449bd9a01d1dc6476d6c`  
Verdict: **PASS_ADVERSARIAL_REVIEW__AUTHOR_FULL_VERIFIER_ENDPOINT_VALID**

## Executive verdict

I tried to invalidate the candidate as a wrong-target result, a trapdoor or
ring-secret attack, an illegal transcript adaptation, an assertion bypass, a
mere algebraic composition flag, an invalid-ring construction, and an
implementation-only verifier error. None of those objections survives.

At the exact claimed full row, the candidate constructs concrete BN254
SMA/KZG, ccGro16, and CPlink objects and places them in the authors' complete
`Signature<Bn254>` type. The byte-identical upstream ordinary verifier accepts
the fresh-message signature. The attacker-owned `phi_star` is absent from a
terminal ring that is an exact permutation of 1,024 valid KGO values. No
signing-oracle output, ring-member secret, setup trapdoor, or hidden label is
passed into the attack constructor. Changed-message and post-transcript ring
mutation controls reach the unchanged SMA verifier and reject.

This clears the technical hostile-review gate for a zero-signing-query
fresh-message false-membership forgery. It does not by itself authorize public
promotion: fresh-context independent reproduction, final exact-target history
recheck, publication review, and an exact release candidate remain required.

## Exact target and source identity

- Revision-2 PDF SHA-256:
  `4badb60ab91e825303575acea02ddad0d8bc7bc9fe883aef4dc694323a56d2d6`.
- Author repository commit:
  `b312e41b069857209eb680c156692bb5d2b456b4`.
- Author tree: `caa8cd22b7df5d6e4698d6628b07ea4e8e23d451`.
- The commit is the exact author-source pin already used by the 2026-11-30
  corrective reassessment.
- Candidate changes relative to that commit are only:
  `Cargo.toml` (one new binary declaration) and the untracked attacker binary
  `src/bin/lrs_pair_swap_attack.rs`.
- `git diff --check` passed.

The verifier stack was not patched. Candidate and clean upstream hashes match:

| File | SHA-256 |
|---|---|
| `src/lrs/verify.rs` | `16a7d55ca2ccb07d6561cf28da77d6bc741ffbdcd4ac0c379b6c9d423cb1f7c9` |
| `src/sma/verifier.rs` | `943f294e507d3505e725817c5c15f1494594a572ea976ac9e8cab97e9c926811` |
| `src/cc/verifier.rs` | `e503d6ad83f8329066c1c3cc6bc0471e12a572f5052f15609ce89444ebc477ba` |
| `src/link/snark.rs` | `70f18e65aaf61d4c494ec40fc057da3fb0f687e218bd0936e16bd69673afb9fa` |

`Cargo.lock` is unchanged, SHA-256
`f8f9e7f716c62d5021e68350bcb7736290239a6b06cf15b647236e304a40c46e`.

## Independent hostile execution

The reviewer used a separate Cargo target directory and a fresh release build:

```text
RAYON_NUM_THREADS=1 cargo run --release --locked --offline \
  --bin lrs_pair_swap_attack -- \
  /data/ePrintAudit/public/ePrint-Signature-Audit/attacks/constant-size-lrs/evidence/public-evidence.json
```

Toolchain:

```text
rustc 1.82.0 (f6e511eec 2024-10-15)
cargo 1.82.0 (8f40fc59f 2024-08-21)
```

Raw output reported:

```text
AUTHOR_FULL_VERIFIER_ATTACK=PASS
PROFILE=BN254_n1024_m1024
SIGNING_QUERIES=0
HONEST_FULL_ROW_ACCEPT=true
FORGED_FRESH_MESSAGE_ACCEPT=true
CHANGED_MESSAGE_ACCEPT=false
POST_TRANSCRIPT_RING_MUTATION_ACCEPT=false
OUTSIDE_PHI_ABSENT=true
RING_IS_KGO_PERMUTATION=true
NONZERO_B_SUPPORT=254
PAIR_SWAP_COUNT=124
BASELINE_MISSING_COEFF_ZERO=false
ACCEPTED_MISSING_COEFF_ZERO=true
ATTACK_BUILD_SECONDS=0.518376
TOTAL_SECONDS=1.618928
```

The outer timed command, including a clean release build, took 42.36 seconds
wall time and at most 797,020 KiB RSS. The program-level total above includes
setup, an honest full-row baseline, attack construction, positive verification,
and two negative controls. The two expected negative controls emit Rust panic
diagnostics because the upstream SMA verifier expresses rejection through
`assert_eq!`; `catch_unwind` maps those panics to `false`. The positive path
does not panic and returns `true` from the unchanged outer verifier.

Evidence hashes:

| Artifact | SHA-256 |
|---|---|
| hostile stdout | `160f095b8b3eb182ee95cfc0d2c7cf420e5e8c999318e0cd1787b47799e04029` |
| hostile stderr | `16dd12c4eeb0d2ae6a5173fd264ab8783aa5fc07e41f6ea2d28f9ed2e5638397` |
| hostile time record | `a09242e97738e3c8f01a9fbb8f12cfe3e617a81057d1d2065ce7c54d4683f530` |

## Independent algebra check

Let

```text
A(X) = r + phi_star X
B(X) = r_b + sum_i b_i X^i
S(X) = r_s + sum_i s^i b_i X^(n+1-i).
```

The unchanged verifier's three public polynomials are exactly the candidate's
`H`, `U_core`, and `T`; the verifier adds
`delta_phi X^n - delta_d2 X^(n-1)` to form `U_full`. Its main pairing equation
therefore commits to

```text
F = B(delta_b S + H) - A U_full - S T - delta_o X^(n+1).
```

Direct coefficient collection gives

```text
[X^(n+1)]F
 = delta_b   sum_i s^i b_i(b_i-1)
 + delta_o   (sum_i b_i-1)
 + delta_phi (sum_i b_i phi_i-phi_star).
```

The `delta_eq` terms cancel. This matches the candidate indexing and the
previous independent paper derivation. Every coefficient other than degree
`n+1` is available in the public SMA CRS; the author setup explicitly replaces
`g_(n+1)` with the identity. The candidate asserts the missing coefficient is
zero before constructing `pi`.

For each of 254 public pairs `(a_j,c_j)`, the candidate fixes

```text
b_(2j+1) = 2^j / (a_j-c_j),   b_(2j+2)=0.
```

Swapping pair `j` changes the weighted sum by `-2^j`. Because the BN254 scalar
modulus is below `2^254`, the canonical 254-bit expansion of any required field
residue selects an orientation. This is direct decomposition, not grinding.
The candidate selects the terminal ring only after the base challenges and
keeps it fixed for the KZG transcript, exactly as permitted by revision 2's
terminal-output game and as required by the negative ring-mutation control.

The KZG proof is not a Boolean flag: the candidate constructs the three
quotient polynomials at the verifier-derived point, commits to their batched
combination with actual BN254 public SRS points, and the unchanged pairing
check accepts. The ccGro16 and CPlink paths likewise construct real proof
objects using honest witnesses for the attacker's outside key.

## KGO and attacker-input boundary

The attack binary reads only the 1,024 public `phi` values from the retained
JSON. It ignores the retained coefficients, public-key coordinates, and every
secret. The candidate recomputes its own `b` vector and terminal orientation.

As a hostile check, the original challenger/reproducer was rerun in a new
directory. It regenerated the evidence byte-for-byte:

```text
465e1c4273312f9a4937d3d08b12ca9e09e2117aebe1e8e4d5146a33f939e0a4
```

The reproducer creates all 1,024 entries by the advertised BabyJubJub scalar
mapping followed by MiMC91 and passes only their public values into `forge`.
The independent validator rechecked every curve equation and MiMC mapping.
The fresh evidence and retained evidence compare equal. Thus the candidate's
ring is a permutation of genuine KGO outputs, not arbitrary field elements.

`phi_star` comes from the valid author circuit witness used to generate an
honest ccGro16 proof. This is an attacker-owned outside key, not a ring-member
secret. Using one's own signing witness to forge false membership in a ring
that excludes that key is permitted and is precisely the claimed consequence.
The attack constructor receives no honest signature. The separate honest
signature produced in `main` is a stack health check and is not passed to
`build_attack` or read by it.

The constructor receives public CRS/proving/evaluation keys, as ordinary
signers do. It never receives or reconstructs the SMA setup scalar, a CC
trapdoor, or a link trapdoor. Its only SMA operations are public multiscalar
multiplications.

## Objections and dispositions

| Objection | Disposition |
|---|---|
| The target verifier was changed to accept the forgery. | **Rejected.** All four verifier components are byte-identical to the clean author commit. |
| The result is still only a polynomial-array model. | **Rejected.** Actual BN254 group elements, ccGro16 proof, CPlink proof, and complete author `Signature` object are constructed and verified. |
| Rust release mode removes the verification assertions. | **Rejected.** `assert!` and `assert_eq!` remain active; only `debug_assert!` is removed. Both negative controls visibly panic at the SMA pairing check. |
| `catch_unwind` converts a positive verifier failure into success. | **Rejected.** A panic maps to `false`; the positive path returns `true`. |
| The ring entries are arbitrary field elements or attacker-known secrets. | **Rejected.** Fresh deterministic challenger execution regenerated the exact KGO evidence, and the candidate reads only public `phi` values. |
| The attacker key is secretly in the ring. | **Rejected.** Exact field comparison confirms absence before and after orientation. |
| The attack uses the SMA setup trapdoor or unavailable `g_(n+1)`. | **Rejected.** No trapdoor enters the constructor; the missing coefficient is asserted zero before public-SRS MSM. |
| Ring orientation is chosen too late. | **Rejected.** It is chosen after base challenges but before ring-dependent KZG objects, and revision 2 has no earlier ring-registration event. |
| ccGro16/CPlink are still abstract completeness assumptions. | **Rejected.** Both real author proof objects are generated and their unchanged verifier paths accept. |
| The honest baseline is a signing-oracle query used by the attack. | **Rejected.** It is not an input to the attack constructor and mutates no shared state. The attack itself uses zero signing outputs. |
| The forged message is not fresh. | **Rejected.** The honest baseline uses a distinct message; the attack message is never submitted to `sign`. |
| This is only an implementation bug. | **Rejected.** The mechanism is the already-reviewed revision-2 missing-coefficient/adaptive-ring algebra; author-source acceptance supplies the previously missing concrete endpoint. |

## Qualifications that remain binding

1. The author repository has no signature byte codec or parser. This review
   therefore establishes acceptance of a complete typed `Signature<Bn254>` by
   the unchanged ordinary verifier, not an on-wire 687-byte artifact. This is
   not a blocker under the controlling endpoint, which expressly allows an
   unchanged-author-verifier result, but publication must not claim parser or
   wire compatibility.
2. `SmaComm` stores openings `r,r_b` in memory even though the verifier never
   reads them. Their presence is not needed for acceptance and should not be
   described as part of the paper signature encoding.
3. The exact source commit postdates the revision-2 PDF, but it is the source
   pin already selected by the corrective reassessment and identifies itself
   as the implementation of the paper. No conclusion transfers to another
   paper revision or source commit without comparison.
4. The outside key uses the repository's valid fixed circuit witness. A fresh
   reproducer should either retain the explicit attacker-owned-fixture scope or
   generate a fresh valid circuit witness; it must not imply that any ring
   secret was recovered.
5. The program is deterministic for the reviewed seed. Publication claims
   should be an algebraic all-instance construction subject to negligible
   challenge degeneracies, supported by the derivation, rather than a measured
   multi-key success-rate claim.

## Gate decision

The prior corrective classification was justified because the old package had
no concrete outer proofs or full verifier run. The newly recovered full author
repository and the candidate execution remove that exact blocker. The result
now qualifies technically as a practical zero-query fresh-message design
forgery against the specified revision-2 profile, subject to the qualifications
above.

**Adversarial-review decision:** PASS. Authorize a fresh-context independent
reproducer. Do not promote or publish until that reproduction and all later
charter gates pass.
