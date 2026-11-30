# Reassessment — 30 November 2026

**Current status: `CONDITIONAL_FINDING`; not a counted attack.** This package
preserves a conditional E.2-policy Figure-8 retargeting result for the frozen
ePrint 2024/649 endpoint. It must not be read as an unconditional verified
attack against Sphinx-in-the-Head.

If outer `H1` maps an `n`-bit input to Appendix E.2 `hash_1` and a `2n`-bit
input to `hash_1a`, then `hash_1a(u,0^n)=hash_1(u)`. Under that policy and a
natural statement-bound completion of `TVf`, one honest signature on the empty
bit string can be retargeted to a fresh `n`-bit message, winning the paper's
Figure-8 non-frameability game at epoch zero. The retained typed-model replay
supports this conditional statement; its evidence validator passes 132/132
assertions.

The frozen paper does not unambiguously specify that outer dispatcher. The
pinned 2026 source implements neither outer `sid` nor a complete
group-signature verifier, so author-verifier acceptance was not established.
The replay also uses ideal credential and proof capabilities and a selected
completion of underspecified `TVf` behavior. The later TOPS endpoint was not
assessed and receives no verdict here.

Accordingly, this finding contributes **zero** to the project's verified-attack
total. The derivation, model, and evidence are retained without deletion or
rewritten history. The PDF was rebuilt and `SHA256SUMS` refreshed for this
corrective release; the current classification is given by this notice,
`README.md`, `metadata.json`, and `paper/attack.tex`.
