# A Bit Too Approximate: A Conditional Section-6.4 Finding

> **REASSESSMENT — 30 NOVEMBER 2026: `CONDITIONAL_FINDING`; NOT A COUNTED
> ATTACK.** The zero-vector inequality is a valid conditional Section-6.4
> theorem, but no complete advertised verifier, honest working row, or
> unchanged author verifier was instantiated. See
> [`REASSESSMENT-2026-11-30.md`](REASSESSMENT-2026-11-30.md).
>
> **AI disclosure.** This audit used the OpenAI model Daybreak Blue at the
> ultra reasoning level. OpenAI Codex generated and selected this title and
> intentionally chose “A Bit Too Approximate” as wordplay on the scheme name
> Higher-Bit Approximate-ISIS and on the verifier radius becoming too
> permissive. OpenAI Codex assisted with the cryptanalysis, implementation,
> experiments, review coordination, and technical writing. A separately
> tasked AI agent performed hostile adversarial review, and a fresh-context AI
> agent independently reproduced the result. No independent human
> verification was performed or required.

This report records a conditional theorem and specification/correctness warning
for Construction 1 of Le Dévéhat, Shizuya, and Hasegawa's
[*On the Higher-bit Version of Approximate Inhomogeneous Short Integer
Solution Problem*](https://eprint.iacr.org/2022/1144), IACR ePrint 2022/1144.
For every completion whose verifier and thresholds obey Section 6.4, the
all-zero vector satisfies both inequalities for every message in all three
Figure 3 “This work” row tuples. The paper does not supply an instantiated
endpoint on which that implication was tested.

The corrected PDF is at
[`paper/attack.pdf`](paper/attack.pdf), and its source is at
[`paper/attack.tex`](paper/attack.tex), and the public conditional-model
reproducer is documented in [`reproducer/README.md`](reproducer/README.md).

| Field | Result |
|---|---|
| Publication status | `CONDITIONAL_FINDING`; non-counted specification warning |
| Scheme | Higher-Bit Approximate-ISIS hash-and-sign signature, Construction 1 |
| Target | IACR ePrint 2022/1144; pinned PDF SHA-256 `cbbbb33cacef911548d52de7990eff74479dbb2e4ab9467974770107458cabeb` |
| Target authors | Anaëlle Le Dévéhat, Hiroki Shizuya, Shingo Hasegawa |
| Construction family | Lattice hash-and-sign with higher-bit approximate trapdoors |
| Result | Conditional theorem: every Section-6.4-compliant completion accepts `x=0` for every target vector in the three row tuples |
| Technique | Set `x=0`; the symbolic lower contribution `sqrt(n)b^d s` to `alpha` exceeds the canonical target-space bound `sqrt(n)(q-1)` |
| Technique provenance | The generic zero-vector Approx-ISIS boundary is due to Chen–Genise–Mukherjee (ASIACRYPT 2019); no technique novelty claim |
| Evaluated row tuples | All three Figure 3 “This work” tuples: claimed AISIS costs 75.0, 155.4, and 153.9 bits; none is a complete verifier instantiation |
| Signing queries | 0 |
| Primary evidence | Conditional audit model: 3/3 row tuples, 2 targets/row, both lifts, all 12 checks accepted; 3.63 s wall, 62,800 KiB peak RSS |
| Independent evidence | Conditional audit model: 3/3 row tuples, 64 targets/row, both lifts, 384/384 checks accepted; 11.40 s wall, 61,072 KiB peak RSS |
| Recorded environment | AMD EPYC Processor; one worker |
| Classification | Paper/specification level only; not an instantiated attack |
| Source status | Authors' proof-of-concept is cited as private communication; the executable is an audit-selected paper-level completion with no honest signing |
| Human verification | Not performed; not required by the audit charter |
| Attack-history status | No prior public attack against the exact scheme was located in the searches performed as of 2026-10-14; bounded moderate-high confidence |

## Impact

Construction 1 accepts a signature `x` when

```text
||x|| <= beta
||b^d A x - H(message)|| <= alpha.
```

Section 6.4 states that the bounds `||x|| <= s` and
`||e|| <= b^l sigma + sqrt(n)b^d s` must be respected when setting `beta` and
`alpha`. Therefore every compliant completion has

```text
beta >= s
alpha >= sqrt(n)b^d s.
```

At `x=0`, the first norm is zero and the residual is `-H(message)`, independent
of `A`. Every canonical representative in `Z_q^n` has norm at most
`sqrt(n)(q-1)`, while the centered maximum is smaller. The paper defines
`k=ceil(log_b(q))`, hence `q<=b^k`. For the three printed row tuples,
`b^d s/(b^k-1)` is respectively `45.4069`, `67.6229`, and `3.8959`.
Thus the exact conditional implication is

```text
||[-H(M)]||_2 <= sqrt(n)(q-1)
               <= sqrt(n)(b^k-1)
               <  sqrt(n)b^d s
               <= alpha.
```

Consequently, every Section-6.4-compliant completion would accept the same
public zero vector for every message and public key. No complete advertised
completion or author verifier was available to instantiate that consequence.

## Reproduction

Run the quick conditional-model path on fresh full-dimension synthetic matrices
and eight fresh target vectors per row:

```sh
./reproducer/reproduce.sh --quick
```

Run the 64-target conditional-model path:

```sh
./reproducer/reproduce.sh --full
```

Both modes test all three row tuples, both canonical and centered lifts, the
audit-completed verification inequalities, and precommitted in-domain
diagnostics. They use
one worker and zero signing queries. Successful output contains
the historical banner `"ATTACK REPRODUCTION: PASS"`; it means that the
conditional model passed, not that an advertised verifier was attacked.
Deterministic committed fixtures are in [`reference-output.json`](reference-output.json)
and [`all-rows-reference-output.json`](all-rows-reference-output.json).

## Exact scope and missing specification

The quantified claim is limited to Construction 1 under every `alpha,beta`
completion that follows Section 6.4. The paper does not give concrete row-wise
values for `alpha`, `beta`, or `sigma`; it prints `tau`, the Gaussian width of
`R`, instead. It does not fix threshold rounding, a residue lift, the
hash-to-vector mapping, byte order, public-key or signature serialization, or
the source of the cited private proof-of-concept. The table also does not
provide a complete Ring mapping.

For those reasons, this package does not claim a replay against author code,
an exact wire profile, or honest signing. The executable instantiates
`q=b^k`, both natural lifts, an explicit SHAKE256 random oracle, and fresh
uniform full-size matrices. The conditional inequality is independent of
these choices because it holds for every matrix and target vector.

Figure 3 contains additional inconsistencies that matter for interpretation:

- its third “This work” row reports `||y||_2=50533.7` and `s=3989.3`, although
  Section 6.4 states `||x||<=s`;
- the printed `||e||` values are much smaller than the Section 6.4 worst-case
  bound and are not labelled `alpha`; and
- Figure 2's matrix public-key size formula does not reproduce Figure 3's
  kilobyte values without an unstated structured representation.

These issues prevent an exact implementation-profile or forgery claim. They do
not change the conditional `x=0` theorem for a hypothetical completion that
obeys the paper's explicit Section 6.4 instruction.

## Prior technique and attack-history status

Chen, Genise, and Mukherjee introduced Approx-ISIS and explicitly identified
the generic zero-vector boundary in *Approximate Trapdoors for Lattices and
Smaller Hash-and-Sign Signatures*, ASIACRYPT 2019. This audit claims no novelty
for that technique. The retained contribution is the conditional application
to the higher-bit construction's published symbolic threshold prescription and
all three printed row tuples.

No prior public attack against the Higher-Bit Approximate-ISIS hash-and-sign
signature of ePrint 2022/1144 was located in the searches performed as of
2026-10-14. This is a dated, bounded result rather than an absolute priority
claim. The final-history handoff has SHA-256
`daadbc0743cb5ff1c76d2b1cd842261157e3dd438f06bc35579ee1529431c81b`;
its sealed evidence manifest has SHA-256
`9702681ceaaeb90882e0d04c9058f4558fe3f0a5412be2211bd3ede6212d4657`.

## Files

- [`metadata.json`](metadata.json): machine-readable finding record;
- [`REASSESSMENT-2026-11-30.md`](REASSESSMENT-2026-11-30.md): corrective classification and evidentiary boundary;
- [`affected-rows.json`](affected-rows.json): Figure 3 row transcription;
- [`paper/attack.tex`](paper/attack.tex): corrected report source;
- [`paper/attack.pdf`](paper/attack.pdf): corrected report PDF;
- [`reproducer/hbaisis_reference.py`](reproducer/hbaisis_reference.py):
  audit-model verifier relation and experiment core;
- [`reproduce.py`](reproduce.py): fresh eight-message wrapper;
- [`reproduce-all-rows.py`](reproduce-all-rows.py): fresh 64-message wrapper;
- [`SHA256SUMS`](SHA256SUMS): refreshed corrective-release package seal.

