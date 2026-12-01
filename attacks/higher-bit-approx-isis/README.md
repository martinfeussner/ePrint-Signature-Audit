# A Bit Too Approximate: zero-query public-block forgery

> **PROMOTION — 1 DECEMBER 2026: `VERIFIED_ATTACK`.** A new direct attack on
> the explicit matrix Construction 1 supersedes the package's earlier
> conditional-only classification. The [30 November reassessment](REASSESSMENT-2026-11-30.md),
> conditional theorem, code, and fixtures remain preserved as historical
> evidence.
>
> **AI disclosure.** This audit used the OpenAI model Daybreak Blue at the
> ultra reasoning level. OpenAI Codex generated and selected the title and
> deliberately chose “A Bit Too Approximate” as wordplay on Higher-Bit
> Approximate-ISIS and on the approximation exposing a public solvable block.
> OpenAI Codex assisted with cryptanalysis, implementation, experiments,
> review coordination, and technical writing. Separate AI agents performed
> hostile review, independent implementation and reproduction, and final
> endpoint adjudication. Independent human verification was not performed or
> required.

| Field | Result |
|---|---|
| Scheme | Higher-Bit Approximate-ISIS signature, explicit matrix Construction 1 |
| Target | [IACR ePrint 2022/1144](https://eprint.iacr.org/2022/1144), pinned PDF SHA-256 `cbbbb33cacef911548d52de7990eff74479dbb2e4ab9467974770107458cabeb` |
| Scheme authors | Anaëlle Le Dévéhat, Hiroki Shizuya, and Shingo Hasegawa |
| Family | Lattice hash-and-sign with higher-bit approximate trapdoors |
| Result | Zero-signing-query fresh-message forgery on a constant fraction of honest keys |
| Technique | Invert the exact-uniform compressed public `Ahat` block modulo 32 and solve a coefficientwise-ceiled fresh target |
| Technique originality | No general technique novelty claimed; uses standard binary elimination and Hensel lifting |
| Affected parameters | TW-1 `(n,m)=(512,3584)` and TW-2 `(1024,7168)`; `q=65536`, `B=2048`, `Q=32` |
| Honest-key success | Exact `prod_i(1-2^-i)`, approximately `0.288788095` |
| Signing queries | 0 |
| Primary execution | 0.27 s TW-1; 1.08 s TW-2; 4.33 s complete suite, 59,388 KiB peak, 1 worker |
| Independent reproduction | PASS with a separately written full-dimension implementation, singular controls, and tamper controls |
| Endpoint | Complete paper-level matrix verifier; no author code, codec, or deployed implementation claim |
| Exclusions | TW-3; all-keys claim; compact Ring wire profile; separate Ring attack count |
| Publication status | `VERIFIED_ATTACK`; counted once |
| Last attack-history search | 1 December 2026; no prior public exact-target attack located |

## Impact

For approximately 28.88% of honestly generated TW-1 or TW-2 matrix keys, an
attacker can sign any fresh message using only the public key and one hash
evaluation. The attack does not merely identify an affected key: the same
linear solve returns a complete in-domain length-`m` signature accepted by the
paper's ordinary verification inequalities. No signing oracle, trapdoor,
sampler state, malformed key, fault, hash grind, or special message is used.

## Attack at a glance

Write `B=b^d` and `Q=q/B`. The imported key generation prints

```text
A0 = [I_n, Ahat | F - [I_n,Ahat]R],
Ahat <- uniform Z_q^(n x n),
A = HighBits_d(A0)/B.
```

Because `1<B`, the compressed identity block is zero. The following block
`C=floor(Ahat/B)` is exactly uniform over `Z_Q^(n x n)`. For TW-1 and TW-2,
`Q=32`. If `C mod 2` is invertible, hash a fresh message to `h`, set
`t_i=ceil(h_i/B) mod Q`, solve `Cz=t mod Q`, and return

```text
x = (0_n, z, 0_(m-2n)).
```

Then `BAx=Bt mod q`, so every canonical coefficient of `BAx-h` is in
`[0,B-1]`. The unsigned signature bound is `31 sqrt(n)` and the residual
bound is `2047 sqrt(n)`. Both lie below the printed `s`, below the displayed
honest norms, and below the Section-6.4 threshold floor for TW-1/TW-2 under
both unsigned and centered conventions.

A uniform matrix over `Z_32` is invertible exactly when its reduction modulo
two is invertible. The exact honest-KeyGen probability is therefore
`prod_i(1-2^-i)`, approximately `0.288788095` at both dimensions.

## Reproduction

Python 3.10 or newer and the standard library suffice. Run the primary
full-dimension attack and controls:

```sh
./reproducer/reproduce.sh --quick
```

Run the primary and independently structured implementations:

```sh
./reproducer/reproduce.sh --full
```

Successful output contains `"result": "ATTACK REPRODUCTION: PASS"`, zero
signing queries, accepted fresh-message forgeries for TW-1/TW-2, rejected
singular-block controls, and passing exact-target tamper controls. The primary
and independent implementations use different domain labels and lifting
structures.

## Exact scope and limitations

- The counted endpoint is the explicit mathematical matrix Construction 1.
  The target publishes no executable, byte codec, or fixed hash adapter, so no
  byte-for-byte implementation claim is made. The derivation works for every
  target vector and uses only ordinary in-range signature coordinates.
- Figure 3's compact sizes appear to describe an underdefined Ring profile,
  not the printed full matrix. A natural Ring completion also admits a public
  unit attack, but that endpoint is not sufficiently specified and is not
  counted separately.
- TW-3 has `Q=1024`; neither generic solution bound falls below the
  conservative `beta=s` gate. TW-3 is not claimed.
- The attack succeeds on a constant fraction of honest keys, not every key.
  Singular keys may have other solvable targets or tail-column routes, but the
  package makes no such claim.
- No novelty is claimed for Gaussian elimination, modular inversion, Hensel
  lifting, or the generic Approx-ISIS zero-vector observation.

## Historical conditional finding

The earlier package proved that every Section-6.4-compliant completion accepts
the zero vector because its symbolic error floor covers the target space, but
it lacked a complete instantiated endpoint and was correctly reclassified as
a non-counted conditional finding on 30 November. The new public-block attack
does not depend on the disputed Ring completion, sampler, simulator, or
uninstantiated correctness slack, so the earlier endpoint objection no longer
controls.

The historical code remains in `reproducer/hbaisis_reference.py` and
`reproducer/report.py`. Its deterministic fixtures are retained as
[`historical-conditional-reference-output.json`](historical-conditional-reference-output.json)
and
[`historical-conditional-all-rows-reference-output.json`](historical-conditional-all-rows-reference-output.json).

## Attack history and repair direction

No prior public attack against the Higher-Bit Approximate-ISIS signature of
ePrint 2022/1144 was located in the searches performed through 1 December
2026. This is a bounded search result, not a priority claim.

A repair must remove every public short-preimage route, not merely disguise
this square block. A revised proposal should publish one complete matrix or
Ring endpoint, concrete thresholds and residue conventions, codecs,
hash-to-vector rules, test vectors, and a new proof and parameter analysis.

## Files

- [`paper/attack.pdf`](paper/attack.pdf) — self-contained attack paper.
- [`paper/attack.tex`](paper/attack.tex) — paper source.
- [`reproducer/direct_matrix.py`](reproducer/direct_matrix.py) — primary attack.
- [`reproducer/independent_matrix.py`](reproducer/independent_matrix.py) — independent implementation.
- [`reference-output.json`](reference-output.json) — deterministic primary fixture.
- [`all-rows-reference-output.json`](all-rows-reference-output.json) — primary plus independent fixture.
- [`REASSESSMENT-2026-11-30.md`](REASSESSMENT-2026-11-30.md) — preserved historical correction.
- [`metadata.json`](metadata.json) — machine-readable scope and provenance.
- [`SHA256SUMS`](SHA256SUMS) — package seal.
