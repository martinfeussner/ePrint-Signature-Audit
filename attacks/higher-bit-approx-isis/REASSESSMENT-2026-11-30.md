# Reassessment — 30 November 2026

**Historical status on 30 November 2026: `CONDITIONAL_FINDING`; not a counted
attack.** This conclusion was correct for the zero-vector evidence then under
review. A distinct direct public-block forgery against the explicit matrix
Construction 1 was found and independently verified on 1 December 2026; it
supersedes this document for the package's current classification. This
reassessment remains preserved to record the older theorem and its exact
evidentiary boundary.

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

Accordingly, the zero-vector finding itself contributes **zero** to the
project's verified-attack total. The later matrix public-block forgery is the
single counted attack. The old derivation and code remain in
`reproducer/hbaisis_reference.py` and `reproducer/report.py`; its deterministic
fixtures are retained as `historical-conditional-reference-output.json` and
`historical-conditional-all-rows-reference-output.json` without deletion or
rewritten history. The current classification is recorded in `README.md`,
`metadata.json`, and `paper/attack.tex`.
