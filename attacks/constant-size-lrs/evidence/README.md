# Public evidence

- `public-evidence.json` is the deterministic full-row public evidence. It
  contains 1,024 public KGO triples, the 254 public pair coefficients and swap
  bits, the outside public key, missing-coefficient values, and positive and
  negative-control predicates. It does not disclose ring secret keys.
- `independent-full-row-stdout.txt` and `independent-full-row-time.txt` are the
  raw output and GNU time record from the sealed primary independent run.
- `independent-validator-output.txt` records the results of a separately
  written validator for both the ordinary and `python -O` runs. It checks the
  public curve equations, MiMC hashes, pair arithmetic, and predicate records;
  the full replay, rather than this validator alone, regenerates KGO points
  from the fixed scalar stream and recomputes the complete transcript.

The evidence SHA-256 is
`465e1c4273312f9a4937d3d08b12ca9e09e2117aebe1e8e4d5146a33f939e0a4`.
The sealed independent-reproduction manifest has SHA-256
`d4e595f593b0df32bf4cd8d122684be5023ff0795c10b5904ff3fbcadd6db883`.

In the authenticated raw stdout, `ATTACK_RECEIVED_RING_SECRETS=FAIL` and
`SETUP_TRAPDOOR_USED=FAIL` mean those prohibited conditions were false; they
are successful access-boundary checks, not failed attack verdicts.

The historical files above demonstrate exact full-profile SMA Equation 15 and
KZG Equation 17 execution. Their ccGro16 and CPlink flags certify
honest-witness relations rather than emitted proof objects.

The `author-full-*` records added by the follow-up are the controlling endpoint
evidence. They record real BN254 proof objects, a complete typed author
signature, acceptance by the unchanged author verifier, and the changed-
message and post-transcript ring controls. The independent reproduction uses
a different public KGO pool and an attack-only binary with no signing call;
its separate honest diagnostic exports no signature object. No record claims
an outer 687-byte encoding because the author repository exposes no signature
codec or parser.

The three imported Markdown review reports retain their original two-space
hard line breaks so their public copies remain byte-identical to the sealed
private evidence and to the report hashes recorded in metadata. The local
`.gitattributes` file narrowly exempts only those three frozen reports from
Git's trailing-whitespace diagnostic; it does not alter their contents.
