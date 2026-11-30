# Corrective reassessment of five findings — 30 November 2026

> **Later full-verifier follow-up.** This document records the corrective
> classification at the time it was released. Later on 30 November 2026, a
> complete clone of the pinned Constant-Size LRS author source supplied the
> previously missing SMA/KZG, ccGro16, CPlink, combined-signature, and ordinary
> verifier endpoints. A complete zero-query fresh-message forgery then passed
> the unchanged author typed verifier and independent reproduction. That new
> evidence promotes Constant-Size LRS to `VERIFIED_ATTACK`; see the
> [follow-up notice](../../attacks/constant-size-lrs/FULL-VERIFIER-FOLLOW-UP-2026-11-30.md).
> The other four dispositions in this note are unchanged.

This note records a targeted correction to five published audit packages. The
review began from public-repository commit
`b8d96cf71491a5b8ea9de842a652f83ed5620dd4` and re-examined the exact target
revisions, pinned source artifacts, complete verifier endpoints, and retained
reproduction evidence. Each case received a source-first reconstruction before
the existing finding was disclosed, a hostile review after disclosure, and a
separate adjudication against primary evidence. Agreement among reviewers was
not treated as proof.

The correction preserves the original derivations, programs, outputs, and
papers as research history. It changes how the findings are classified and
described: one remains a qualified verified attack, while four are retained as
non-counted conditional findings.

| Scheme and exact target | Classification after reassessment | Controlling reason |
|---|---|---|
| Miraidon-S, ePrint 2026/997 v4 | **`VERIFIED_ATTACK`**, qualified corrected-specification endpoint | Algorithm 4 and Section 4.1 uniquely require `c0`-Merkle / `c1`-flat at the typed-object level. Honest signatures and zero-witness forgeries pass that same corrected verifier at both printed Level-I `k` values. |
| D-James, ePrint 2026/1650 v5, q5/128 | **`CONDITIONAL_FINDING`**, not counted | Equivalent-signer recovery is reproduced for the unrestricted-coordinate implementation branch, but those keys are outside the displayed factor-through-single-`Y` family and v5 does not resolve which family is normative. |
| Higher-Bit Approximate-ISIS, ePrint 2022/1144 | **`CONDITIONAL_FINDING`**, not counted | The zero-vector inequality is valid for every Section-6.4-compliant completion, but the paper gives no numerical thresholds, complete advertised verifier, or honest working instantiated row. |
| Constant-Size LRS, ePrint 2025/1174 revision 2 | **`CONDITIONAL_FINDING`**, not counted | The adaptive-ring missing-coefficient algebra is reproduced, but no complete proof objects, signature, or unchanged-author or demonstrably faithful complete-verifier acceptance were demonstrated. |
| Sphinx-in-the-Head, frozen ePrint 2024/649 | **`CONDITIONAL_FINDING`**, not counted | The zero-extension identity is exact under one outer-`H1` dispatcher, but neither the frozen specification nor pinned source normatively fixes that dispatcher or supplies the complete outer verification path. |

## Miraidon-S: retained with an explicit endpoint

Printed Algorithm 6 reverses the `c0` and `c1` aggregate operations and is not
an honest complete verifier for Algorithm-4 signatures. The signing algorithm,
Section 4.1, and the provenance of the Merkle proof nevertheless determine one
typed-object correction: `c0` is verified as a Merkle root and `c1` as a flat
aggregate. Honest exact-rank signatures and public-key-only zero-witness
forgeries pass this same corrected verifier for both printed Level-I choices,
`k=43` and `k=44`; changed-message and exact-rank controls reject as expected.

This remains a practical fresh-message forgery against that corrected abstract
verifier. It is not a claim of acceptance by literal Algorithm 6, an unchanged
author full-signature verifier, or an author wire parser, none of which is
available. The reassessment also found and repaired a support-dependent Merkle
frontier bug in the primary public reproducer; the separate verifier did not
share that defect. See the package's
[corrective notice](../../attacks/miraidon-s/REASSESSMENT-2026-11-30.md).

## Four findings retained without attack-count credit

- **D-James.** Two full-size unrestricted-coordinate keys support the recovered
  equivalent signer and fresh-signing endpoint. At `n_y=111>n=94`, however,
  the displayed single-`Y` construction has cross-slice rank at most 94, while
  the executed keys have rank 111. The result therefore cannot be presented as
  a v5-wide break. See the [D-James notice](../../attacks/d-james/REASSESSMENT-2026-11-30.md).
- **Higher-Bit Approximate-ISIS.** The symbolic threshold prescription implies
  zero-vector acceptance, but the advertised rows omit the values and complete
  semantics needed to instantiate an honest signer and verifier. The retained
  result is a conditional theorem and specification warning. See the
  [Higher-Bit notice](../../attacks/higher-bit-approx-isis/REASSESSMENT-2026-11-30.md).
- **Constant-Size LRS.** The coefficient-level adaptive-ring construction and
  KZG identities survive review. The package does not construct the required
  SMA/KZG, ccGro16, and CPlink proof objects or obtain full-verifier acceptance,
  so it does not yet establish a complete forgery or linkability-game win. See
  the [LRS notice](../../attacks/constant-size-lrs/REASSESSMENT-2026-11-30.md).
- **Sphinx-in-the-Head.** Appendix E.2 supplies the relevant zero-extension
  identity, but applying it to the outer session identifier requires a dispatcher
  selected by the audit model rather than fixed by the frozen endpoint. The
  later article is a separate endpoint and receives no verdict here. See the
  [Sphinx notice](../../attacks/sphinx-in-the-head/REASSESSMENT-2026-11-30.md).

## Publication effect

At the time of this corrective release, the dashboard and catalog counted 18
verified practical design attacks and 4 conditional findings. The later
Constant-Size LRS follow-up changes the current totals to 19 and 3,
respectively. Conditional packages remain
public so their exact algebra, negative controls, and limitations can be
inspected; they contribute zero to the verified-attack total. Reclassification
does not assert that the four underlying schemes are secure, and no result is
transferred to a later revision without a new target and endpoint review.
