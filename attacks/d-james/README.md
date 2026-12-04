# D-James and the Giant Rank Defect

## Practical equivalent signing against the exact cited q5/128 source endpoint

> **AI disclosure and review status.** This audit used the OpenAI model
> Daybreak Blue at the ultra reasoning level. OpenAI Codex generated and
> selected the title, including its D-James/“giant” scheme-specific wordplay.
> Target reconstruction, attack-history searching, cryptanalysis,
> implementation, experiments, the initial manuscript, and publication
> packaging were AI-assisted. Separately instructed AI agents performed
> source-first review, hostile adversarial review, fresh-key reproduction,
> and independent public-only validation. Independent human verification has
> not been performed and is not claimed.

The public Dragon cross tensor of the exact paper-cited `xdjames` q5/128
source profile exposes a two-dimensional generalized-Gabidulin parent.
Recovering that hidden structure and completing the public HFE-IP block gives
an equivalent signer. On a prospectively fixed fresh key, the public-only
attack produced a nonzero canonical signature on a fresh message that the
unchanged source verifier accepted without a signing query or the nominal
secret key.

Status: **`VERIFIED_ATTACK` for the exact cited source endpoint below.** This
is not a claim against the materially different printed revision-7
construction.

| Field | Result |
|---|---|
| Scheme context | D-James, ePrint 2026/1650 |
| Exact target | `mjosaarinen/xdjames@4328ab366c066554094033297eb1ef3ec8b21c6f`, tree `14b0c18bf0028f0b6b6d4bc595d44157ff8f51d1` |
| Profile | `d-james-128-q5`, `(q,n,m,n_y)=(5,94,73,111)` |
| Endpoint | Homogeneous zero target, no printed `N(Z,Y)`, unrestricted-coordinate `L_i(y)`, canonical 28-byte signature, source SHAKE/salt semantics |
| Result | Public-only equivalent signer and zero-query fresh-message forgery |
| Technique | Hidden matrix-Gabidulin recovery, rank-metric HFE-IP completion, and public Dragon-map recovery |
| Signing queries | 0 |
| Fresh-key trials | 1/1; one-key evidence, not an all-key theorem |
| Fresh-run cost | 323.254 s summed stage wall time; 250,880 KiB peak RSS; 1 worker |
| Acceptance | Unchanged source `scheme.verify`, exactly fresh salt 1 |
| Controls | Changed message, one-symbol mutation, all-zero signature, malformed encoding, deterministic regeneration, and private-leak audit all passed |
| Printed revision 7 | **Not attacked:** its nonzero target, `N(Z,Y)`, and specification/interface differences remain outside the claim |

## Why this is now counted

The [30 November 2026 reassessment](REASSESSMENT-2026-11-30.md) correctly
withdrew the earlier v5-wide classification. The two earlier rank-111 keys
belonged to an unrestricted-coordinate branch and not to v5’s displayed
factor-through-single-`Y` family; only paper-equation acceptance had been
shown.

The present result does not reverse that conclusion. It identifies and pins a
different, complete target boundary: the paper-cited source commit itself.
For that endpoint, the exact key generator, public-key codec, hash/salt map,
signature codec, and ordinary verifier are executable. A newly generated key
was attacked from public data, and the resulting fresh-message signature was
accepted by the unchanged source verifier. The source signing function was
never called, and the attacker view contained no seed, seed digest, secret
key, legitimate signature, or signing-oracle response.

Thus the package remains conditional with respect to printed v5/v7 semantics
but is a verified practical design attack against the exact cited source
profile.

## Attack outline

Write the hidden field as `K=F_(5^94)`. Each of the 111 public Dragon
signature/hash slices unexpands to a word in

```text
span_K {t, t^(5^-1)}.
```

Three public `111 x 94` matrix pencils yield maximal-minor resultants. Their
unique degree-94 factor reconstructs the hidden field and expansion basis;
the Frobenius intersection recovers the 73-dimensional output trace support.

Polarizing the public signature/signature block produces trace-adjoint
operators. The HFE contribution has linearized support `{-1,0,1}` and the
two-form internal perturbation contributes rank at most four. A public
rank-metric decoder separates them, recovers the common two-dimensional IP
plane, and completes an equivalent HFE-IP map. Two output coordinates then
recover each of the 111 Dragon-map pairs. The completed public object signs
arbitrary source hash vectors without recovering the nominal secret key.

For the fresh run, the signer tried the 25 IP guesses and roots of the
resulting degree-six polynomial. It found a nonzero 94-symbol signature after
28 root attempts. Canonical encoding produces the 28-byte value

```text
c2bb1bec6d88a61e96c7d4581626ac43aeee881f989d8c93a21f2403
```

The unchanged source verifier accepts it only at salt 1 for the precommitted
fresh message. No salt accepts it for the precommitted changed message.

## Evidence and review

The fresh package was sealed before key generation. A static reviewer passed
the exact bytes after dry-runs in both the sandbox and actual execution
context. The one authorized run then sealed 70 public files and all 17 stage
records. A validator written and sealed before seeing the result independently
replayed the package, source, stage, freshness, public-boundary, resource, and
verifier evidence.

A separate hostile reviewer reconstructed the 315,763-byte public key,
recomputed all 512 public hashes, manually evaluated the equations, and called
the unchanged source verifier. Its independent checks passed 41/41; the
prospective validation passed 57/57. The reproduced signature and public key
differ from the earlier retained-key primary result.

The public evidence hashes are:

- sealed attack package: `abfb61ab05b23bf8cc867ef8d53ab3b509060c1e0228e61a4501de9807b083f5`;
- independent static review: `ab43e5887620d74941de757119ab4b17d10bfc397b646219077a077e78d5bd0e`;
- 70-entry run manifest: `c067bd1937d02ececbbdffd41b13318d0d0929fad2a1642a103d48527d0d72fc`;
- prospectively sealed validator: `1c44ca7cc5fb018d291ecd396e7ef79996065a2cbf4b79a78db02e6f1283d254`;
- independent validation result: `6f6009ab7eb2d693c38d363abf85860405378e8583cb4651ad6f7932f9ba648a`;
- hostile result review: `32ae556797c83c0efa09784ba8634daaea0b90aff7f3cc9f09d7e3763e7404ce`;
- final history gate: `0d894b5444e893df03205a7baa465124769a2baf5a2e19decc1883dd4727924d`.

## Reproduction

The new portable package is under
[`reproducer/source-exact/`](reproducer/source-exact/).

The quick standard-library replay reconstructs the public key, recomputes the
hashes, and invokes the unchanged bundled source verifier:

```bash
cd attacks/d-james/reproducer/source-exact
./reproduce-quick.sh
```

The full public recovery requires Magma V2.29 or a compatible later version:

```bash
./reproduce-full.sh
```

It starts from the public coefficient JSON and recomputes the determinant
interpolations, resultants, field basis, rank-metric completion, equivalent
signer, fresh forgery, and unchanged-source verification. No recovered basis
or secret key is included in the public package.

The older root-level reproducer and `REASSESSMENT-2026-11-30.md` are retained
as historical evidence for the separate v5 unrestricted-branch analysis.
Their broader labels and all-ones paper target do not define the verified
source-endpoint claim.

## Prior art and chronology

The hidden matrix-Gabidulin step specializes Vinçotte’s attack on Miranda,
which builds on Le’s matrix-code work. We claim no novelty for that primitive,
Gabidulin decoding, trace-adjoint representations, HFE/IP analysis, or
MinRank methods. Tao, Petzoldt, and Ding provide the relevant HFE
key-recovery/MinRank-S foundation.

Searches completed through 7 October 2026 located no earlier public attack on
the exact D-James target. Patarin and Roullet later added a note dated 8
October reporting a distinct MinRank-S adaptation with target rank `d+1+r`
and polynomial-time equivalent-key recovery; the current ePrint record was
updated on 9 October. Our independently reproduced result instead follows the
Dragon-cross-tensor/Gabidulin route and applies only to the homogeneous cited
source profile. We infer neither absolute priority nor causality from these
dates.

## Scope limitations

- Printed revision 7 uses a nonzero target and adds `N(Z,Y)`; it is not
  attacked here.
- The printed single-`Y` and unrestricted `L_i` descriptions remain
  materially different. The claim is the executable source endpoint, not an
  adjudication of which printed description is normative.
- Evidence is one prospectively fixed fresh key plus one earlier retained-key
  primary result. No all-key theorem or statistical success rate is claimed.
- No q5/256 or other parameter row was executed.
- The recovered object is an equivalent signer, not necessarily the nominal
  secret key.

## Acknowledgements

The computations were performed on the Norwegian Research and Education Cloud (NREC), using resources provided by the University of Bergen and the University of Oslo.
