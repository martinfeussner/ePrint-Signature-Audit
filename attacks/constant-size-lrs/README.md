# Constant-Size LRS: adaptive ring-permutation algebraic candidate

> **POST-PUBLICATION REASSESSMENT — 30 NOVEMBER 2026.** This package is a
> **non-counted verified algebraic candidate**, published as a
> `CONDITIONAL_FINDING`, not a verified attack. The
> adaptive-ring missing-coefficient algebra survives review, but no complete
> LRS signature, full-verifier acceptance, or formal scoped-linkability-game
> violation was demonstrated. See
> [`REASSESSMENT-2026-11-30.md`](REASSESSMENT-2026-11-30.md).

| Field | Value |
|---|---|
| Scheme | Efficient Constant-Size Linkable Ring Signatures for Ad-Hoc Rings via Pairing-Based Set Membership Arguments |
| Target | [ePrint 2025/1174](https://eprint.iacr.org/2025/1174), revision 2 dated 24 November 2025 |
| Scheme authors | Min Xie, Zhengzhou Tu, Man Ho Au, Junbin Fang, Xuan Wang, and Zoe Lin Jiang |
| Family | Pairing-based scoped linkable ring signature using ccGro16, CPlink, and optimized KZG-backed set membership |
| Competition history | None located; the paper is the ACM CCS 2025 full version |
| Result | Verified full-profile coefficient-vector construction for the optimized SMA layer; complete fresh-message LRS forgery not demonstrated |
| Technique | Adapt the ordered ring after the base SMA challenges by orienting 254 honest KGO key pairs, cancelling the sole unavailable SRS coefficient |
| Technique originality | No general technique novelty claimed; the contribution is the concrete application to this scheme's transcript and Equation 15 |
| Affected parameters | Authors' BN254 evaluation: BabyJubJub/MiMC91, `n=m=1024`, ccGro16, CPlink, optimized KZG-backed SMA |
| Signing queries | 0 in the algebraic candidate model |
| Measured independent replay | 63.85 s wall, 24,576 KiB peak RSS, one worker, for the deterministic Python paper model only |
| CPU/workers | AMD EPYC Processor under KVM (64 vCPUs available); the run used one Python worker and one thread |
| Design level | The candidate targets revision-2 design algebra, but the complete-attack publication gate is not met |
| Condition | The adversary chooses the final ordering of an ad-hoc ring after the base commitments, as the paper API and security game permit |
| Independent reproduction | PASS for the deterministic coefficient-vector replay and evidence validation only |
| Execution boundary | Formal SMA Equation 15 and KZG Equation 17 identities replayed; no BN254 SMA/KZG group proof, `C'`, ccGro16 proof, CPlink proof, complete signature, serialization, or full-verifier run |
| Project count | No; `publication_status=CONDITIONAL_FINDING`, `candidate_only=true`, `attack_counted=false`, and `counts_as_verified_attack=false` |
| AI provenance | AI-assisted cryptanalysis, implementation, review coordination, reproduction, and writing; Daybreak Blue at ultra reasoning; separate adversarial review PASS |
| Human verification | Not performed and not required by the project |
| Last attack-history search | 23 October 2026; final exact-target recheck PASS |

## Impact

The replay verifies a substantial algebraic weakness in the optimized SMA
layer. At `n=m=1024`, an outside key absent from the final ring can be paired
with formal public-SRS coefficient vectors that cancel the sole unavailable
coefficient and satisfy the displayed SMA/KZG identities. It uses no signing
query, ring secret, setup trapdoor, malformed ring element, or exhaustive
search.

That is not yet a complete LRS forgery. The package does not instantiate the
required BN254 group objects, `C'`, ccGro16 or CPlink proofs, complete
signature tuple, or 687-byte serialization, and it does not obtain acceptance
from an unchanged author verifier or a demonstrably faithful complete paper
verifier. The result therefore does not count as a project attack.

## Attack at a glance

The optimized SMA base challenges `H_s`, `H_t`, `H_u`, and `H_agg` bind the
message tag and commitments but omit the ordered ring
`Phi=(phi_1,...,phi_n)`. For commitment coefficients `b_i`, expansion of the
paper's Equation 15 at the sole unpublished G1 SRS power `X^(n+1)` gives

```text
E = delta_b   sum_i s_i b_i(b_i-1)
  + delta_o  (sum_i b_i-1)
  + delta_phi(sum_i b_i phi_i-phi_star).
```

Before the challenges, pair 508 honest public-key hashes as `(a_j,c_j)` for
`0 <= j < 254`, put `b_j=2^j/(a_j-c_j)` at one position of each pair, and put
zero at the partner and remaining 516 positions. Swapping pair `j` later
changes the weighted membership term by exactly `-2^j`. After `delta` is
known, the 254-bit expansion of the required BN254 residue selects the pair
orientations and makes `E=0`. The final ring is only a permutation of the
fixed honest-key multiset, while `phi_star` remains absent.

The later KZG challenge does include the final ordered ring. That does not
repair the earlier omission: after the orientation cancels the missing
coefficient, the formal KZG commitments and quotient identity can be computed
for that final ring. The retained replay establishes this at the coefficient
level, not by constructing actual pairing-library proof objects.

## Exact scope

The candidate and retained run cover the paper's claimed full evaluation row
`eprint-2025-1174-v2-bn254-babyjubjub-mimc91-n1024-m1024`. Every ring entry is
an exact BabyJubJub/MiMC91 KGO output and all 1,024 hashes are distinct. Exactly
254 nonzero coefficients use uncorrupted entries, and the attacker key is not
in the ring. The exceptional event `delta_phi=0` has probability `1/q`; an
attacker starts a new transcript in that event. Equal hashes within a selected
pair are detectable and require replacing that pair; this is negligible under
the paper's hash assumptions.

The reproducer validates formal SMA Equation 15 and KZG Equation 17 identities
at the full row, under the intended repair of the printed malformed `P_t` and
a consistent message-tag transcript. It checks the outside-secret and
common-opening relations only as Boolean composition predicates. Those
predicates are not ccGro16/CPlink proof generation or verification, and the
internal `ordinary_accept` flag is not ordinary-verifier acceptance. The
authors publish only a partial benchmark/reference artifact; no complete
external LRS verifier, outer codec, or known-answer test was located.

## Reproduction

Python 3 and the standard library are sufficient. From this directory:

```bash
python3 -B reproduce.py --reference
python3 -B reproduce.py
python3 -B reproduce-all-rows.py --reference
./reproducer/reproduce.sh --quick
./reproducer/reproduce.sh --full
```

The quick commands independently validate the retained evidence. A fresh
coefficient-model run normally takes about one minute and regenerates the
byte-identical public evidence. Use `--raw-output-dir PATH` with either direct
entrypoint to retain its core and validator logs. The historical JSON field
`full_attack_reproduced: true` records success of that model only; after the
2026-11-30 reassessment it must not be read as a complete-signature or
full-verifier result.

## Evidence and controls

The positive run has zero at the missing `X^(n+1)` coefficient, passes SMA
Equation 15 and KZG Equation 17, and satisfies both honest-witness relations.
Three independently checked controls reject the corresponding coefficient-
model composition flag:

- retaining the pre-challenge pair orientation leaves a nonzero unavailable
  coefficient and fails Equation 15;
- flipping pair zero after the proof is fixed makes the ring-bound KZG check
  fail; and
- changing the message rederives the transcript and fails both SMA checks.

The ordinary and hostile `python -O` reproductions emitted byte-identical
evidence. The full deterministic replay regenerated every KGO output from the
fixed scalar stream. A separate validator checked every BabyJubJub curve
equation, MiMC91 public-key hash, pair coefficient, residue bit, and reported
predicate without importing the attack implementation; that standalone
validator does not derive points from the committed KGO scalars or recompute
the complete transcript. See [`evidence/`](evidence/),
[`reference-output.json`](reference-output.json), and
[`all-rows-reference-output.json`](all-rows-reference-output.json).

## Relationship to known techniques

The complete-statement binding requirement for Fiat--Shamir transforms is
classical, and KZG commitments and missing-power polynomial algebra are
established techniques. Binary expansion of a public field residue is also
elementary. No general method novelty is claimed. The contribution is the
target-specific observation that revision 2 leaves the ordered ring out of
its base SMA challenges, together with the 254-pair construction that turns
that omission into a verified full-profile algebraic false-membership
candidate for the optimized SMA layer.

## Limitations

- An application that canonically fixes and authenticates ring order before
  the base commitments could block this exact permutation route. Revision 2
  imposes no such lifecycle on its ad-hoc rings.
- The paper calls the BN254 row 128-bit. This package records that as the
  authors' claim and does not endorse it as a current independent estimate.
- The paper samples secrets in the full BN254 scalar field, while the partial
  source circuit decomposes 253 bits. The retained outside secret happens to
  be below `2^253`; no broader source-conformance claim follows.
- The replay emits formal coefficient arrays, not actual BN254 SMA/KZG group
  objects or an encoded optimized-SMA proof.
- It constructs no `C'`, ccGro16 opening or proof, complete CPlink
  statement/witness or proof, complete signature tuple, or 687-byte
  serialization.
- No complete author LRS verifier, codec, or KAT was located, and no
  demonstrably faithful complete paper verifier was implemented or run.
- The intended `P_t` polynomial repairs a malformed free-index expression in
  the paper, and the message-tag byte transcript is not specified by the
  target. These are binding conformance qualifications.
- A complete one-signature false-membership forgery is not demonstrated. No
  collection of complete same-scope signatures, pairwise `Link=0` results, or
  Definition-B.2 terminal output was constructed, so a formal scoped-
  linkability-game violation is also not demonstrated.

## Repair direction

Bind the complete ordered ring statement into every base challenge that is
used to aggregate the SMA relations, before any response or proof component
can depend on those challenges. If applications intend canonical ring order,
specify and authenticate that lifecycle as part of the signed statement. Any
repair requires a new proof and full interoperability testing; this package
does not claim a drop-in patched construction.

## Sources and provenance

- Target paper: [IACR ePrint 2025/1174](https://eprint.iacr.org/2025/1174)
- Venue DOI: [ACM CCS 2025](https://doi.org/10.1145/3719027.3744830)
- Author source: [pinned commit `b312e41`](https://github.com/TuZhengzhou/lrs-v2/tree/b312e41b069857209eb680c156692bb5d2b456b4)
- Attack paper: [PDF](paper/attack.pdf) and [LaTeX source](paper/attack.tex)

OpenAI Codex reconstructed and analyzed the target, prepared the experiment,
coordinated independent AI review and reproduction, and drafted this package.
The original review gates passed at the coefficient-model boundary. A later
independent reassessment finalized on 2026-11-30 supersedes the original
classification and binds the limitations above. The final exact-target
recheck remains date-bounded: “No prior public substantive attack against
ePrint 2025/1174 revision 2 was located in the searches performed through
2026-10-23.” Independent human verification has not been performed. Current
status: `CONDITIONAL_FINDING`; technical disposition: non-counted verified
algebraic candidate, complete forgery not demonstrated.
