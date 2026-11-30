# Reassessment — 30 November 2026

> **SUPERSEDED FOR THE ENDPOINT CLASSIFICATION LATER ON 30 NOVEMBER 2026.**
> This notice remains the accurate disposition of the coefficient-only
> evidence available when it was issued. A later complete-source follow-up
> constructed real SMA/KZG, ccGro16, and CPlink objects and a complete typed
> signature accepted by the unchanged author verifier. After hostile review,
> fresh-context independent reproduction, and a current attack-history recheck,
> the exact paper/source endpoint was promoted to `VERIFIED_ATTACK`. See
> [`FULL-VERIFIER-FOLLOW-UP-2026-11-30.md`](FULL-VERIFIER-FOLLOW-UP-2026-11-30.md).
> The historical derivation and correction below are intentionally preserved.

This notice implements and binds the final independent adjudication dated
2026-11-30. It supersedes the original classification and endpoint claims for
this package without withdrawing the historical derivation, replay, or raw
evidence.

## Current disposition

For ePrint 2025/1174 revision 2 at `n=m=1024`, the deterministic
coefficient-vector replay verifies the adaptive-ring construction that
cancels the sole unavailable SMA coefficient. The formal Equation 15 and
Equation 17 identities hold under the intended repair of the paper's malformed
`P_t` expression and a consistent message-tag transcript.

Publication status: **`CONDITIONAL_FINDING`**. The technical disposition is a
non-counted verified algebraic candidate. This is not a `VERIFIED_ATTACK` and
does not count as a completed practical attack under the project charter.

## Endpoint boundary

The retained replay does not:

- instantiate actual BN254 SMA/KZG group proof objects or their standard
  encodings;
- construct `C'`, a ccGro16 opening or proof, a complete CPlink
  statement/witness or proof, or a complete LRS signature tuple;
- emit the claimed 687-byte signature serialization;
- obtain acceptance from an unchanged author verifier or a demonstrably
  faithful complete paper verifier; or
- construct complete same-scope signatures and pairwise `Link=0` results for
  the terminal experiment in Definition B.2.

The replay's `cc_ok`, `link_ok`, and `ordinary_accept` values are
relation/composition flags. They are not proof-object verification or
full-verifier acceptance. Likewise, the historical JSON field
`full_attack_reproduced` denotes success of the coefficient model, not a
complete LRS forgery.

Consequently, neither a complete fresh-message false-membership forgery nor a
formal scoped-linkability-game violation has been demonstrated. Abstract
completeness of ccGro16 and CPlink is not substituted for constructed proof
objects and observed acceptance.

## Evidence retained

The reassessment preserves the substantive positive result: revision 2 permits
the terminal ring order to be chosen after the base SMA challenges, the
254-pair orientation is direct rather than a search, the missing-coefficient
formula is correct, and the later KZG transcript binds the final order only
after the useful base coefficients are known. Formal public-SRS coefficient
vectors and the negative controls remain useful evidence for that algebraic
mechanism.

The exact target is revision 2 dated 24 November 2025, PDF SHA-256
`4badb60ab91e825303575acea02ddad0d8bc7bc9fe883aef4dc694323a56d2d6`.
No conclusion transfers to another revision without a new semantic and
endpoint review.

## Count and reconsideration rule

The machine-readable record now sets
`publication_status=CONDITIONAL_FINDING`, `conditional_finding=true`,
`candidate_only=true`, `attack_counted=false`, `counts_as_verified_attack=false`,
and `verified_attack=false`. Reconsideration requires a complete signature
containing actual SMA/KZG group objects, `C'`, ccGro16 and CPlink proofs,
accepted by an unchanged author verifier or a demonstrably faithful complete
paper verifier. A scoped-linkability claim additionally requires the complete
multi-signature and `Link` endpoint.
