# Reassessment — 30 November 2026

**Current status: `CONDITIONAL_FINDING`; not a counted attack.** This package
preserves a Section 6.4 theorem and specification/correctness warning for the
frozen ePrint 2022/1144 endpoint. It does not establish a forgery against a
complete advertised instantiation or an unchanged author verifier.

For every completion that implements Construction 1's paper-level verifier
and chooses thresholds according to Section 6.4, the all-zero vector satisfies
the verifier inequalities because

```text
||[-H(M)]||_2 <= sqrt(n)(q-1)
               <= sqrt(n)(b^k-1)
               <  sqrt(n)b^d s
               <= alpha.
```

This exact conditional theorem holds for all three Figure 3 “This work” row
tuples. The paper nevertheless gives no numerical `alpha`, `beta`, or
gadget/coset `sigma`, no complete Ring-to-matrix profile, lift, encoding,
rounding rule, honest working row, or public author verifier. The audit replay
selects a completion, uses synthetic inputs, and performs no honest signing.

The third row also reports `||y||_2=50533.7` with `s=3989.3`; it therefore
fails the tight `beta=s` setting used to obtain Figure 2's security expression.
The frozen paper supplies no supported alternative threshold or recalculated
security estimate.

Accordingly, this finding contributes **zero** to the project's verified-attack
total. The derivation and replay outputs are retained without deletion or
rewritten history. The PDF was rebuilt and `SHA256SUMS` refreshed for this
corrective release; the current classification is given by this notice,
`README.md`, `metadata.json`, and `paper/attack.tex`.
