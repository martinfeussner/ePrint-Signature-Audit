# Miraidon-S corrective reassessment — 2026-11-30

Status after reassessment: **`VERIFIED_ATTACK` with a corrected-specification
qualification.** The finding remains counted as a verified practical design
attack only against the uniquely justified corrected typed-object verifier:
`c0` is the Merkle root and `c1` is the flat aggregate.

The reassessment preserved the original report and evidence, but narrowed its
endpoint claims:

- literal Algorithm 6 reverses the two aggregate operations and is not a
  complete honest verifier for Algorithm-4 signatures;
- Algorithm 4, Section 4.1, and the provenance of the Merkle proof uniquely
  force the `c0`-Merkle / `c1`-flat correction at the typed-object level;
- honest complete signatures and zero-witness forgeries pass that same
  corrected verifier at both printed Level-I values, `k=43` and `k=44`;
- an exact-rank gate accepts the tested honest signatures and rejects the
  rank-zero forgery;
- the pinned author source implements only the interactive proof-of-concept,
  not a full signer, full verifier, parser, or wire format; consequently no
  unchanged-author-code or serialized-verifier acceptance is claimed; and
- the original primary reproducer had a support-dependent Merkle-frontier
  traversal defect. The public reproducer now uses the generic recursive
  traversal validated in the reassessment. The independently written verifier
  did not share that defect.

The zero-witness algebra itself is unchanged: setting the coefficient vector
and the opened rank factors to zero makes both protocol branches agree for
every nonzero first challenge. The correction above is not chosen to enable
the attack; it is the only typed-object correction consistent with signing and
honest verification. That is why the finding remains classified as a verified
fresh-message forgery, while its scope is now stated explicitly everywhere.

The original public package was pinned at commit
`b8d96cf71491a5b8ea9de842a652f83ed5620dd4`. This notice records the later
classification and evidence correction without deleting the historical
artifact.
