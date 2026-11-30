# Constantly Out of Order: zero-query forgery against Constant-Size LRS

> **FULL-VERIFIER FOLLOW-UP — 30 NOVEMBER 2026.** A complete clone of the
> pinned author repository contains the full Rust LRS stack. The follow-up
> constructs real SMA/KZG, ccGro16, and CPlink proof objects and a complete
> typed signature accepted by the unchanged ordinary author verifier. This
> new evidence supersedes the earlier conditional endpoint classification for
> the exact paper/source pair. The historical
> [reassessment](REASSESSMENT-2026-11-30.md) remains preserved; see the
> [full-verifier follow-up](FULL-VERIFIER-FOLLOW-UP-2026-11-30.md).

| Field | Value |
|---|---|
| Scheme | Efficient Constant-Size Linkable Ring Signatures for Ad-Hoc Rings via Pairing-Based Set Membership Arguments |
| Target | [ePrint 2025/1174](https://eprint.iacr.org/2025/1174), revision 2 dated 24 November 2025 |
| Scheme authors | Min Xie, Zhengzhou Tu, Man Ho Au, Junbin Fang, Xuan Wang, and Zoe Lin Jiang |
| Family | Pairing-based scoped linkable ring signature using ccGro16, CPlink, and optimized KZG-backed set membership |
| Result | Zero-signing-query fresh-message false-membership forgery accepted by the unchanged author verifier |
| Technique | Orient 254 valid KGO key pairs after the base SMA challenges to cancel the sole unavailable SRS coefficient |
| Technique originality | No general technique novelty claimed; this is a target-specific statement-binding failure |
| Affected parameters | BN254 / BabyJubJub / MiMC91 / `n=m=1024` / ccGro16 / CPlink / optimized SMA |
| Signing queries | 0 |
| Primary full-verifier execution | 1.628784 s total, 0.522060 s attack construction, 17,836 KiB peak RSS, one worker |
| Independent attack-only execution | 1.156650 s total, 0.521237 s attack construction, 18,856 KiB peak RSS, one worker |
| Author source | `TuZhengzhou/lrs-v2` commit `b312e41b069857209eb680c156692bb5d2b456b4`, tree `caa8cd22b7df5d6e4698d6628b07ea4e8e23d451` |
| Source repository | [github.com/TuZhengzhou/lrs-v2](https://github.com/TuZhengzhou/lrs-v2) |
| Complete endpoint | Real `Signature<Bn254>` accepted by byte-identical `lrs::verify::verify` |
| Wire boundary | No outer signature codec/parser was located in the pinned commit; no 687-byte serialization claim |
| Design/game condition | Revision 2 permits terminal ad-hoc ring selection and does not register or bind ring order before the base SMA challenges |
| Trials | 2/2 full endpoints on two public KGO pools; the author-valid attacker-owned circuit fixture is fixed rather than a multi-key empirical sample |
| CPU/workers | AMD EPYC Processor under KVM; one Rayon worker/thread per measured run |
| Independent reproduction | PASS on a clean pinned source tree with a different public KGO pool and attack-only process |
| Project count | Yes; `publication_status=VERIFIED_ATTACK` and `counts_as_verified_attack=true` |
| AI provenance | AI-assisted cryptanalysis, implementation, review, reproduction, and writing using OpenAI Daybreak Blue at ultra reasoning; Codex chose the title and its scheme-specific wordplay |
| Human verification | Not performed and not required by the project |
| Last attack-history search | 30 November 2026; PASS with the bounded self-publication qualification below |

## Impact

The attacker chooses a valid key outside a 1,024-member ring, constructs a
complete signature on a fresh message, and obtains acceptance from the
unchanged ordinary author verifier. The final ring is an exact permutation of
valid KGO outputs and does not contain the attacker's key. No signing-oracle
output, ring-member secret, setup trapdoor, malformed ring element,
exhaustive search, or Fiat–Shamir grinding is used. This is a practical
design-level ring-signature unforgeability break at the authors' full claimed
row.

The package does not claim recovery of an honest key or a formal
scoped-linkability-game violation. It also does not claim a byte-level
signature: the pinned author source exposes a complete typed
`Signature<Bn254>` and ordinary verifier, but no outer codec or parser was
located in that commit.

## Attack at a glance

The optimized SMA challenges bind the message and commitments but omit the
ordered ring `Phi=(phi_1,...,phi_n)`. Expansion of the author's main pairing
relation at its sole omitted G1 SRS power gives

```text
E = delta_b   sum_i s^i b_i(b_i-1)
  + delta_o  (sum_i b_i-1)
  + delta_phi(sum_i b_i phi_i-phi_star).
```

Before those challenges, choose 254 disjoint pairs `(a_j,c_j)` of valid public
KGO values and set `b_(2j+1)=2^j/(a_j-c_j)` and `b_(2j+2)=0`. Swapping pair
`j` after the challenge changes the weighted membership term by exactly
`-2^j`. Since the BN254 scalar modulus is below `2^254`, the 254 orientation
bits represent every required residue and make `E=0` directly. The remaining
516 positions have zero coefficients.

The attack then constructs actual BN254 `C_h`, `C_u`, `C_t`, the main SMA
proof, its ring-bound batched KZG quotient proof, a real ccGro16 proof for the
attacker-owned outside key, and a real CPlink proof for the shared commitment
opening. These objects form the author's complete typed signature and pass the
unchanged outer verifier.

## Exact target and source

- Revision-2 PDF SHA-256:
  `4badb60ab91e825303575acea02ddad0d8bc7bc9fe883aef4dc694323a56d2d6`.
- Author commit: `b312e41b069857209eb680c156692bb5d2b456b4`.
- Author tree: `caa8cd22b7df5d6e4698d6628b07ea4e8e23d451`.
- Author `git archive` SHA-256:
  `cb878b43b81d614eedc45b6053a490b325b92537b0064df406a13cbcfb6362bd`.
- `Cargo.lock` SHA-256:
  `f8f9e7f716c62d5021e68350bcb7736290239a6b06cf15b647236e304a40c46e`.
- Ordinary LRS verifier SHA-256:
  `16a7d55ca2ccb07d6561cf28da77d6bc741ffbdcd4ac0c379b6c9d423cb1f7c9`.
- SMA verifier SHA-256:
  `943f294e507d3505e725817c5c15f1494594a572ea976ac9e8cab97e9c926811`.

The source commit postdates the revision-2 PDF but identifies itself as the
implementation of that paper. The result is restricted to this exact
paper/source pair.

## Reproduction

Python 3 and the standard library suffice for the retained coefficient-model
cross-check:

```bash
python3 -B reproduce.py --reference
python3 -B reproduce-all-rows.py --reference
```

The author-verifier reproduction requires Git, Rust/Cargo 1.82-compatible
tooling, and network access on a first uncached run:

```bash
./reproducer/reproduce.sh --author-full
```

It clones the exact author commit into a caller-controlled temporary
directory, validates the commit, tree, lockfile, and verifier hashes, adds
only the attack and separate honest-diagnostic binaries, and runs Cargo with
the locked dependency graph. Signing occurs only in the later diagnostic
process; the attack process contains no signing call. The package does not
redistribute the complete author repository. Set `TMPDIR`, `CARGO_HOME`, and
`CARGO_TARGET_DIR` to project-specific locations when shared machines require
isolation.

## Evidence and controls

The primary fresh run reports:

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
BASELINE_MISSING_COEFF_ZERO=false
ACCEPTED_MISSING_COEFF_ZERO=true
```

Changed-message and post-transcript ring-mutation controls reach the unchanged
SMA verifier and reject. The author's rejection path uses Rust assertions, so
the harness catches expected negative-control panics and maps them to `false`;
the positive path returns normally. A separate honest signing diagnostic
passes but is not an attack input. The fresh-context independent reproduction
runs that diagnostic in a separate process and its attack binary contains no
signing call.

See [`evidence/`](evidence/) for retained raw outputs, time records, manifests,
and source-hash checks. The earlier coefficient model and its evidence remain
available as an independent algebraic cross-check.

Apart from this project's own post-result public conditional analysis, no
prior independent public substantive attack against ePrint 2025/1174
revision 2 was located in the searches performed through 2026-11-30. This is
a bounded public-search conclusion, not an exhaustive novelty claim.

## Qualifications

- The security game and revision-2 API allow the terminal ad-hoc ring order to
  be selected after the base SMA challenges. A different application that
  normatively fixes, authenticates, and binds canonical order earlier can
  block this exact route; that is not the attacked endpoint.
- The paper samples secrets from the full scalar field while the source
  circuit decomposes 253 bits. The attacker-owned source witness is inside the
  circuit's valid range.
- `SmaComm` stores opening randomness in memory, although the verifier does not
  read it. It is not claimed as encoded signature material.
- The exceptional `delta_phi=0` event requires a restart with probability
  `1/q`; a public collision in a selected pair is detected and replaced.
- The attack-history conclusion is date-bounded and cannot exclude private,
  deleted, embargoed, unindexed, or future work.

## Repair direction

Bind a canonical encoding of the complete ordered ring into every
Fiat–Shamir challenge that determines the aggregate SMA relation before any
proof value can adapt. If deployments rely on canonical order, specify and
authenticate that lifecycle as part of the signed statement. A revised design
needs a new proof, parameter review, codec, and interoperability tests.

## Files

- [`paper/attack.pdf`](paper/attack.pdf) — attack paper.
- [`FULL-VERIFIER-FOLLOW-UP-2026-11-30.md`](FULL-VERIFIER-FOLLOW-UP-2026-11-30.md) — endpoint promotion and evidence boundary.
- [`REASSESSMENT-2026-11-30.md`](REASSESSMENT-2026-11-30.md) — preserved historical corrective reassessment.
- [`reproducer/`](reproducer/) — coefficient-model and full author-verifier reproduction support.
- [`evidence/`](evidence/) — retained public evidence and controls.
- [`metadata.json`](metadata.json) — machine-readable scope, pins, and review status.
