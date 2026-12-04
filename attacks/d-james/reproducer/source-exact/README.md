# Exact cited-source reproducer

This directory reproduces the verified attack against exactly the paper-cited
`mjosaarinen/xdjames` source endpoint at commit
`4328ab366c066554094033297eb1ef3ec8b21c6f` (tree
`14b0c18bf0028f0b6b6d4bc595d44157ff8f51d1`), profile
`d-james-128-q5`.  That endpoint uses homogeneous zero-target equations, no
printed `N(Z,Y)` term, unrestricted-coordinate `L_i(y)` maps, and the source's
canonical 28-byte signature plus SHAKE/salt semantics.

It does **not** reproduce an attack against printed revision 7, its nonzero
target, its `N(Z,Y)` terms, or its still-ambiguous `L_i` description.

## Public attacker boundary

`public-attacker-input.json` contains only the public coefficient tensors,
the zero public right-hand side, public messages and public hash fixtures, and
target provenance.  It contains no seed, seed digest, secret key, legitimate
signature, signing-oracle response, recovered secret, or secret-derived
fixture.  Its SHA-256 is
`6a0d2899ab0892d7de7c10698455ce608898df679eca95eabfbff1a1e7dfbc0d`.

`reference-attack-results.txt` contains the public recovery certificates and
the resulting nonzero signature, not a nominal or equivalent secret key.  The
full path recomputes the hidden field basis, rank-metric completion, and
signature from the public input rather than loading a recovered basis.

The minimal subset of the unchanged upstream Python verifier is preserved
under `upstream/` under its MIT license.  `UPSTREAM_FILES.sha256` binds those
bytes to the cited commit.

## Quick unchanged-verifier replay

Python 3.11 or later and the standard library are sufficient:

```bash
./reproduce-quick.sh
```

The script reconstructs the 315,763-byte public key, recomputes all 512
message hashes, parses and canonically re-encodes the 28-byte signature, and
calls the unchanged source `scheme.verify`.  Exactly salt 1 of the fresh
message accepts.  The changed message, one-symbol mutation, all-zero
signature, and malformed encoding reject.  Its scratch directory is created
under `TMPDIR` (then `TEMP`, then `TMP`, with the current directory only as a
last-resort portable fallback) and removed on every normal or trapped exit.

## Full public recovery

The full attack additionally requires Magma V2.29 or a compatible later
version:

```bash
./reproduce-full.sh
```

By default it creates a disposable directory under the same temporary-root
selection, exports Magma literals from the public JSON, interpolates three
determinant pencils, solves the resultants, recovers the hidden
generalized-Gabidulin representation, completes the public HFE-IP equivalent
signer, forges the fixed fresh message, invokes the unchanged source verifier,
and then removes the directory.  To retain the full outputs, pass one explicit
new directory path; the script refuses to overwrite an existing path:

```bash
./reproduce-full.sh /path/to/new-output-directory
```

The independently reviewed run used one worker, 323.254 seconds summed stage
wall time, and 250,880 KiB peak RSS.  The fresh-key success count is 1/1; this
is not an all-key theorem or success-rate estimate.
