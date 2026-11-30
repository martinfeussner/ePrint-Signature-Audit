# D-James q5/128 unrestricted-branch equivalent-signing recovery

> **Reassessment notice (2026-11-30).** This package is now classified as a
> **non-counted conditional unrestricted-coordinate-map implementation-branch
> result**, not a verified D-James v5-wide attack. Two observed full-size keys
> from that explicit branch were signed successfully at the paper-equation
> level. Neither key belongs to v5's displayed factor-through-single-`Y`
> family, for which no attack endpoint is demonstrated. See
> [REASSESSMENT-2026-11-30.md](REASSESSMENT-2026-11-30.md). This notice and the
> corrected metadata control over broader labels in retained historical
> evidence or reproducer output.

For the unrestricted-coordinate interpretation instantiated by the pinned
pre-v5 `xdjames` implementation, the D-James q5/128 Dragon signature/hash
tensor is an unknown-basis expansion of a two-dimensional generalized
Gabidulin code. Recovering that structure and rank-decoding the public
signature/signature block yields an equivalent HFE-IP central map that signs
fresh public hash vectors for two observed full-size keys.

Status: **`CONDITIONAL_FINDING` / non-counted.** The unrestricted-branch
endpoint is verified for two observed keys; a v5-wide break is not.

| Field | Result |
|---|---|
| Scheme | D-James, with an unresolved v5 Dragon-map-family ambiguity |
| Paper | ePrint 2026/1650 v5 |
| Authors | Jacques Patarin and Alexandre Roullet |
| Family | Multivariate HFE-minus-IP signature with Dragon bilinear terms |
| Attack | Conditional public-key-only equivalent signing recovery for an unrestricted-map implementation branch |
| Technique | Hidden matrix-Gabidulin recovery followed by rank-metric decoding and projected HFE-IP completion |
| Affected row | q5/128 dimensions on the explicit unrestricted-coordinate branch: `(q,n,m,a,n_y,r,D)=(5,94,73,21,111,2,6)` |
| Signing queries | 0 |
| Basis recovery | 97.62 s in an independent clean run |
| Completion and signing | 6:27.45 wall time |
| Peak RAM | 224.28 MB maximum observed recovery memory; 104,960 KiB signer RSS |
| CPU / workers | AMD EPYC Processor under KVM / 1 |
| Layer | Conditional implementation-family / paper-algebra result |
| Conditions | Unrestricted maps `L_0,L_1:F_5^111 -> F_(5^94)`, pinned `xdjames` generator choices, literal v5 `k<d`, and the all-ones projected target |
| Independent reproduction | Two observed full-size unrestricted-branch keys independently supported by the 2026-11-30 reassessment |
| Verification basis | Fresh nonzero signatures satisfy all 73 paper equations; no serialized or shortened v5 verifier is demonstrated |
| Project count | 0; not `VERIFIED_ATTACK` and not a v5-wide result |
| Last attack-history search | 2026-10-07 |

## Impact

On the attacked unrestricted branch, the attack takes only public quadratic
and bilinear coefficients. It recovers an equivalent central representation,
lifts the fixed public right-hand side, and signs a fresh digest without a
signing query or the nominal secret key. On the sealed q5/128 public key, a
nonzero 94-symbol signature satisfies all 73 public equations for a fresh
message at salt 0. The same signature fails for every one of 256 salts on a
changed message.

The recovered representation need not equal the original secret key. It has
the capability relevant to signature security: it produces new signatures
accepted by all 73 paper-level public equations for the attacked branch.

## Fresh-key reproduction

The original release reported a primary execution plus two fresh-key
executions; their historical summaries and `fresh-key-evidence.json` remain
preserved. The 2026-11-30 reassessment independently substantiated only two
raw-key executions: the frozen unrestricted key and one newly generated
unrestricted key. Each regenerated the public structural recovery and
equivalent signer, produced a fresh nonzero signature accepted by all 73
paper equations, and passed 256-salt changed-message controls. The corrected
claim is therefore two observed keys, not the historical `3/3` summary, an
all-key theorem, or a success-rate estimate.

## Why the public tensor reveals a Gabidulin parent

Let `K=F_(q^n)` and write the hidden field input as

```text
X = sum_i a_i sigma_i.
```

Every retained output coordinate has a trace representation
`phi_j(Z)=Tr(t_j Z)`. For q5, the Dragon term associated with public hash
coordinate `s` is

```text
Lambda_(0,s) X + Lambda_(1,s) X^q.
```

If `gamma_i` is trace-dual to `sigma_i`, unexpanding the public coefficient
of `a_i y_s` gives

```text
d_(s,j) = sum_i gamma_i c_(s,i,j)
        = t_j Lambda_(0,s) + (t_j Lambda_(1,s))^(q^-1).
```

For the attacked unrestricted-coordinate branch, all 111 public hash slices
form an `F_5`-subcode of

```text
G_2(t) = span_K {t, t^(q^-1)} in K^73.
```

This is exactly the kind of hidden matrix-Gabidulin structure attacked by
Vinçotte's work on Miranda. We make no originality claim for that recovery
primitive.

For this D-James row, choose three public output columns and form a public
`111 x 94` pencil

```text
A(u,v) = A_0 + u A_1 + v A_2.
```

At the hidden solution, `A(u,v)` has rank 93. Three maximal minors are
reconstructed by exact interpolation on a 95-by-95 grid over `F_(5^3)`.
The gcd of two resultants has factor degrees 1 and 94. The unique degree-94
factor defines the recovered copy of `K`; the common linear factor in `u`
recovers a full-rank hidden expansion basis. Unexpanding all public slices
then gives `K`-dimension two, and intersecting the parent with its Frobenius
shift recovers `span_K(t)`.

## Completing the equivalent signer

Polarizing each public signature/signature quadratic form gives a trace
adjoint operator. The q5 HFE contribution has linearized support
`{-1,0,1}`. The internal-perturbation contribution has image rank at most
four, so each public operator is a dimension-three Gabidulin word plus a
rank-four error.

The implementation decodes the HFE coefficients with an image-space
annihilator. All 73 residual operators have rank four, and the intersection
of their image spaces is the two-dimensional IP plane. Linear algebra then
recovers compatible IP coefficients and lifts their projected quadratic
terms. Two retained output coordinates recover each of the 111 Dragon
coefficient pairs. Random public evaluations certify that the resulting
central map reconstructs the complete projected public map.

For the paper's all-ones public target, the signer solves

```text
Tr(t_j C) = 1,  1 <= j <= 73,
```

enumerates the 25 IP guesses, roots the resulting degree-six polynomial over
`F_(5^94)`, checks IP consistency, and maps the root back to the 94 public
signature coordinates.

## Reproduction

The checked-in attacker input contains public coefficients, the public target,
and public message-hash vectors only. Deterministic key-generation seed
material and secret-derived validation fixtures are excluded.

From the attack directory, the quick verifier uses only Python's standard
library:

```bash
cd attacks/d-james
python3 reproduce.py
```

It recomputes the pinned SHAKE256 message hashes, evaluates all 4,465 public
signature/signature coefficient vectors and all 111 Dragon slices, checks the
73-symbol target, and tests all changed-message salts. It writes canonical
JSON to `result.json`; the checked reference is `reference-output.json`.

An independently implemented direct evaluator repeats the claimed-row check
without the partial-evaluation routine used by `reproduce.py`:

```bash
python3 reproduce-all-rows.py
```

Full public recovery requires Magma V2.29 or later:

```bash
cd attacks/d-james
./reproduce-full.sh
```

The wrapper exports `work/public-data.m` directly from the sanitized JSON,
interpolates all three public minors over `F_(5^3)`, recomputes both
resultants, writes `work/recovered-basis.m`, completes the equivalent signer,
and runs the dependency-free verifier. It does not load a determinant,
resultant, field, basis, trace-support, key-generation, or secret-derived
checkpoint. After signing, `extract_replay_witness.py` parses the generated
salt and signature, requires exact field equality with the published witness,
and sends that generated replay artifact to the public verifier. Expected
hashes and quick-verifier output are recorded in `metadata.json` and
`reference-output.json`. The checked end-to-end transcript hashes and resource
measurements are recorded in `full-replay-evidence.json`.

The same stages may be run individually from `attacks/d-james`:

```bash
mkdir -p work
python3 export_public_magma.py full-q5-128-public-key.json work/public-data.m
magma -b recover.m
magma -b complete_and_sign.m
python3 extract_replay_witness.py --signer-output work/full-attack-results.txt
python3 reproduce.py --forgery work/replay-forgery.json \
  --output work/public-verification.json
```

## Scope

V5 gives two non-equivalent Dragon descriptions when `n_y=111>n=94`:
unrestricted coordinate maps `L_0,L_1:F_5^111 -> F_(5^94)`, and a displayed
construction in which the hash coordinates first factor through one
`Y in F_(5^94)`. Every single-`Y` key has cross-slice rank at most 94. Both
executed keys have rank 111, and the present determinant/pencil recovery loses
its independent equations on exact single-`Y` keys. The attack therefore does
not establish an endpoint for that displayed family.

No conforming v5 implementation is public. The pinned detailed Python/Rust
implementation predates v5 and selects unrestricted coordinate maps, `k<d`
IP terms, two IP forms, random input/output masks, and the 21-coordinate minus
projection. It supports the attacked branch but cannot resolve v5's formal
inconsistency. V5 also states no complete coefficient-sampling distribution.
The experiment replaces the implementation's earlier zero target with the
paper's all-ones example.

V5 does not specify a hash/XOF, salt domain, extension-field polynomial,
encoding, root order, complete serialized verifier, or shortened-interface
verifier. The transcript demonstration pins the independent implementation's
SHAKE256 mapping and 256-salt domain. The equivalent-key recovery itself is
independent of those choices and signs arbitrary public hash vectors. The
verified endpoint is acceptance by all 73 paper equations for the explicit
unrestricted branch, not conformance to a v5 byte format or distribution.

The demonstrated branch uses the literal `k<d` IP range stated by v5's degree
bound. The older author notebook implements `k<=d`, toy dimensions, and a
zero target; that alternate branch is outside the claim. No claim transfers
to the single-`Y` family, q5/256, another row, or a later revision.

## Prior art and provenance

The project located no previous public attack against exact D-James v5 in its
searches as of 2026-10-07. The claim is deliberately narrow: it concerns the
identification and exploitation of the unrestricted branch's public tensor
through fresh paper-equation signing. It does not claim that the component
recovery methods are new or that v5 as a whole is broken.

- Target: [D-James: Ultra Short Multivariate Signatures](https://eprint.iacr.org/2026/1650)
- Vinçotte: [How to break the Miranda signature scheme over matrix Gabidulin codes](https://arxiv.org/abs/2609.30925)
- Le: [Breaking ACDGV MinRank Gabidulin encryption schemes over matrix codes](https://arxiv.org/abs/2608.03328)
- Metouke et al.: [Subcodes of Lambda-Gabidulin Codes for Compact-Ciphertext Cryptography](https://arxiv.org/abs/2604.18282)
- Reconstruction substrate: [mjosaarinen/xdjames at `4328ab3`](https://github.com/mjosaarinen/xdjames/tree/4328ab366c066554094033297eb1ef3ec8b21c6f)

Discovery, history search, cryptanalysis, implementation, adversarial review,
reproduction, and reassessment were AI-assisted. Following the 2026-11-30
reassessment, this is a non-counted conditional implementation-branch result,
not `VERIFIED_ATTACK` and not an unqualified D-James v5 break.
