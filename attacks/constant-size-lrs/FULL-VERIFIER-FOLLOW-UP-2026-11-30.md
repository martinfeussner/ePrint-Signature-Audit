# Full-verifier follow-up — 30 November 2026

This notice records the evidence that supersedes the earlier conditional
endpoint classification for Constant-Size LRS. It does not erase the earlier
[corrective reassessment](REASSESSMENT-2026-11-30.md), which was accurate for
the coefficient-only package then under review.

## Current disposition

For ePrint `2025/1174` revision 2 paired with author-associated source commit
`b312e41b069857209eb680c156692bb5d2b456b4`, the result is a counted
`VERIFIED_ATTACK`: a practical zero-signing-query fresh-message
false-membership forgery at the full BN254 `n=m=1024` row.

The attack constructs actual BN254 SMA/KZG group objects, a real ccGro16 proof
for a valid attacker-owned key outside the ring, a real CPlink proof, and a
complete author `Signature<Bn254>`. The unchanged ordinary author verifier
accepts. The terminal ring is an exact permutation of 1,024 valid KGO outputs
and excludes the attacker key. Changed-message and post-transcript ring
mutation controls reject.

No outer signature codec or parser was located in the pinned commit. The
demonstrated endpoint is therefore complete typed-object acceptance, not the
paper's reported 687-byte wire representation. No scoped-linkability-game
violation or honest secret-key recovery is claimed.

## Why the classification changed

The earlier public package retained only the coefficient model and a sparse
source subset. It correctly did not substitute abstract proof-system
completeness for constructed proofs or verifier acceptance. A later full
clone of the paper-linked repository exposed the complete Rust SMA, ccGro16,
CPlink, LRS signing, and ordinary verification stack. The missing endpoint
could then be tested directly without changing verifier code.

The author-source pin is:

- repository: <https://github.com/TuZhengzhou/lrs-v2>;
- commit: `b312e41b069857209eb680c156692bb5d2b456b4`;
- tree: `caa8cd22b7df5d6e4698d6628b07ea4e8e23d451`;
- `git archive` SHA-256:
  `cb878b43b81d614eedc45b6053a490b325b92537b0064df406a13cbcfb6362bd`;
- `Cargo.lock` SHA-256:
  `f8f9e7f716c62d5021e68350bcb7736290239a6b06cf15b647236e304a40c46e`.

The source commit is dated 22 January 2026 and postdates the revision-2 PDF.
It describes itself as implementing the paper. The claim is restricted to
this exact paper/source pairing and is not transferred to another revision or
commit without comparison.

## Primary and hostile evidence

The primary fresh run used a newly generated public KGO pool and exact
full-profile source semantics. It reports:

- fresh forgery accepted: `true`;
- signing queries: `0`;
- outside key absent: `true`;
- exact KGO permutation: `true`;
- changed-message acceptance: `false`;
- post-transcript ring-mutation acceptance: `false`;
- nonzero coefficient support: `254`;
- total program time: `1.628784` seconds;
- attack construction: `0.522060` seconds; and
- peak RSS: `17,836` KiB on one worker.

A separately tasked hostile reviewer rebuilt from a clean target, confirmed
that the LRS, SMA, ccGro16, and CPlink verifier files were byte-identical to
upstream, regenerated the public pool, rederived the missing-coefficient
formula, and reproduced the endpoint. The hostile report SHA-256 is
`53a91f76c374012b78722c2224bba6b426c52a6990710bafb9aec7ebc13fa0e4`.

## Fresh-context independent reproduction

A fresh-context reproducer used a different KGO pool and exact Rust/Cargo
1.82.0. Its attack binary contains no signing call. The honest stack diagnostic
ran afterward in a separate process, used a distinct message, and exported no
signature object.

The independent attack-only run passed with:

- total time: `1.156650` seconds internally, `1.16` seconds by GNU time;
- attack construction: `0.521237` seconds;
- peak RSS: `18,856` KiB;
- one Rayon thread;
- 254 nonzero and nonbinary coefficients;
- 132 selected pair swaps; and
- nonempty real SMA/KZG, ccGro16, and CPlink objects in the complete typed
  signature.

The fresh KGO pool SHA-256 is
`c16712666f17f7be998da455c03e9f7b82ac1583583e7f2db02f2897e7095dde`.
Neither its ephemeral seed nor member secrets were exported. The independent
evidence-manifest SHA-256 is
`18d88313ba0b3ba3f93ccbafccf42245244ab4e20df03f759376f6ab1bd762e9`,
and the report SHA-256 is
`be5cd5b00aa578934a115e27d9259735f50a583537cc19d99a55b8150e248081`.

## Attack history

Apart from this project's own post-result public conditional analysis, no
prior independent public substantive attack against ePrint 2025/1174
revision 2 was located in the searches performed through 2026-11-30. The
search is date-bounded and does not establish technique novelty. The history
manifest SHA-256 is
`b9c719f9ff341e400490f65ae861018063e4ac217e74cf45e140b8b17adad206`.

## Count effect and preserved limitations

The machine-readable record now sets `publication_status=VERIFIED_ATTACK`,
`attack_counted=true`, `counts_as_verified_attack=true`,
`verified_attack=true`, `conditional_finding=false`, and
`candidate_only=false`. The repository dashboard changes from 18 verified / 4
conditional findings to 19 verified / 3 conditional findings. The total
number of catalogued and audited schemes does not change.

The following qualifications remain binding:

- no outer codec/parser acceptance or 687-byte wire artifact is claimed;
- the attacker-owned key uses the pinned repository's valid circuit fixture;
- the game permits terminal ad-hoc ring selection and supplies no earlier
  ring-order registration event;
- the two measured full endpoints use different public KGO pools but the same
  valid attacker fixture, so they are not presented as a multi-key success
  rate; and
- no conclusion transfers to a different paper revision, source commit, or
  externally canonicalized ring-order lifecycle.
