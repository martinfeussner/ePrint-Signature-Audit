# Reproducer

This package provides two complementary reproductions of the full claimed
`n=m=1024` BN254/BabyJubJub/MiMC91 profile from revision 2 of ePrint
2025/1174. From the attack directory, run:

```bash
./reproducer/reproduce.sh --quick
./reproducer/reproduce.sh --full
./reproducer/reproduce.sh --author-full
```

Quick mode independently validates the retained 1,024-key public evidence,
including every BabyJubJub curve equation and MiMC91 key hash. Full mode
regenerates all KGO outputs, performs the adaptive 254-pair orientation,
executes SMA Equation 15 and KZG Equation 17, checks the honest ccGro16 and
CPlink witness relations, and runs three negative controls. Full mode normally
takes about one minute on one CPU worker.

`--author-full` clones author commit
`b312e41b069857209eb680c156692bb5d2b456b4`, validates its tree, lockfile,
and verifier hashes, adds the two experiment binaries under `author-full/`,
and builds with the locked Cargo dependency graph. The attack-only binary
contains no signing call. It constructs real BN254 SMA/KZG, ccGro16, and
CPlink objects and submits the complete typed signature to the unchanged
author verifier. The honest stack diagnostic is a separate process and
exports no signature object.

Exact reproduction uses Rust/Cargo 1.82.0, matching the author README. The
first uncached run needs Git and network access for the author clone and Rust
dependencies. Set `LRS_AUTHOR_SOURCE` to a local clone and
`LRS_CARGO_OFFLINE=1` for an offline run with populated caches. Set `TMPDIR`
to an isolated writable directory; no explicit `/tmp` path is used. Set
`LRS_KEEP_WORKDIR=1` to retain the generated source/build tree.

The author repository defines a complete typed `Signature<Bn254>` and
ordinary verifier, but no outer signature byte codec or parser was located in
the pinned commit. Author-full
mode therefore demonstrates typed verifier acceptance, not production of the
paper's reported 687-byte encoding.

The Python implementation remains deliberately scoped. Its SMA/KZG group
elements are public-SRS coefficient vectors and its outer acceptance value is
a model certificate. It is retained as an independently inspectable algebraic
cross-check, not as the controlling full-verifier endpoint.

`upstream/mimc.circom` is copied without modification from author-source
commit `b312e41b069857209eb680c156692bb5d2b456b4`. Its embedded GPLv3 notice is
preserved. The rest of this reproducer uses only the Python standard library.
