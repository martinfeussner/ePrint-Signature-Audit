# Reassessment — 2026-11-30

This notice records the controlling classification of the D-James package
after an independent source-first and hostile reassessment of ePrint
2026/1650 version 5, q5/128. It supersedes the broader scheme-level status and
claim language in the original release while preserving its derivation,
reproducer, and evidence files as historical research artifacts.

## Corrected status

**Non-counted conditional unrestricted-coordinate-map implementation-branch
result; not a verified D-James v5-wide attack.**

Against the unrestricted-coordinate interpretation instantiated by `xdjames`
commit `4328ab366c066554094033297eb1ef3ec8b21c6f`, with v5's literal `k<d`
support and all-ones projected target, the public attack recovered an
equivalent signing representation for two observed full-size keys. It made
fresh nonzero signatures satisfying all 73 public equations. The result is
paper-equation acceptance and recovers an equivalent signer, not the nominal
secret key.

## Decisive scope boundary

Version 5 gives two non-equivalent Dragon key-generation descriptions when
`n_y=111>n=94`: unrestricted coordinate maps
`L_0,L_1:F_5^111 -> F_(5^94)`, and a displayed family in which all hash
coordinates first factor through one `Y in F_(5^94)`. Every key from the
displayed single-`Y` family has public cross-slice rank at most 94. Both
executed keys have rank 111, so neither belongs to that family. The current
determinant/pencil recovery also loses its independent equations on exact
single-`Y` keys. No attack endpoint is demonstrated for that family; this is
not a claim that it is secure.

Version 5 does not select between these descriptions or specify a complete
coefficient-sampling distribution. The pinned pre-v5 implementation supports
the unrestricted interpretation but is not normative authority for v5.

## Exact limitations

- The reassessment independently supports two observed full-parameter keys,
  not an all-key theorem or success-rate estimate. The historical `3/3`
  package summary is preserved but is not used for the corrected claim.
- Acceptance was checked against all 73 paper-level public equations. No
  complete serialized v5 verifier or 163-bit shortened interface is defined
  or demonstrated.
- The executed branch uses unrestricted coordinate maps, literal `k<d`, the
  nonzero all-ones projected target, and the pinned pre-v5 generator choices.
- No claim transfers to the displayed single-`Y` family, the author
  notebook's toy `k<=d`/zero-target branch, q5/256, any other parameter row,
  or any later revision.
- The finding remains useful cryptanalytic evidence for the explicit branch,
  but contributes zero to the repository's verified-attack count.

Reconsideration requires either an authoritative target clarification that
selects the unrestricted family or a qualifying equivalent-signing/fresh-
forgery endpoint for the displayed single-`Y` family. Historical reproducer
output labels do not override this reassessment.
