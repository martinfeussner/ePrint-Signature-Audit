# ePrint Signature Audit

An AI-assisted campaign to identify and practically audit digital signature schemes
published on the IACR Cryptology ePrint Archive for which no prior public attack
against the scheme was located.

The project counts only practical, full-parameter, design-level signing compromises:
secret-key recovery with fresh signing, equivalent signing-key or witness recovery
with fresh signing, or efficient fresh-message forgery. Known cryptanalytic methods
are welcome when their application to the target scheme appears previously
unreported. Algebraic or specification-level findings that do not yet clear
the complete-verifier gate are preserved separately and are not counted as
verified attacks. The [30 November 2026 corrective reassessment](docs/reassessments/2026-11-30-five-findings.md)
records the evidence and disposition for the five packages affected by this
classification update. A later same-day
[full-verifier follow-up](attacks/constant-size-lrs/FULL-VERIFIER-FOLLOW-UP-2026-11-30.md)
supersedes the conditional Constant-Size LRS endpoint after real proof objects
and unchanged-author-verifier acceptance were demonstrated.

## Dashboard

| Metric | Count |
|---|---:|
| Schemes identified | 70 |
| Known attacks excluded | 12 |
| Schemes audited | 58 |
| No practical attack found | 36 |
| Verified and independently reproduced practical design attacks | 21 |
| Conditional findings retained but not counted as verified attacks | 1 |

## Practical design attacks

| Scheme | ePrint | Family | Result | Technique | Parameters | Cost | Status |
|---|---|---|---|---|---|---|---|
| [Miraidon-S](attacks/miraidon-s/) | 2026/997 v4 | MinRank identification | Universal fresh-message forgery against the corrected typed-object verifier | Zero witness and rank-zero factors | Both printed Level-I `k` values, plus Levels III and V | 0.49 s `k=44` Level-I forge | Verified; independently AI-reproduced |
| [Bittersweet](attacks/bittersweet/) | 2026/397 v1 | LWR-based MPC-in-the-head | Exact secret-key recovery with fresh signing | Accepted carry comparisons, interval intersection, and weighted LLL/Babai CVP | Level I `d=32` | 313.95 s public pipeline, 236,760 KiB, 1 worker | Verified; independently AI-reproduced |
| [Poulakis--Rolland v2](attacks/poulakis-rolland-v2/) | 2012/134 v2 | Composite-order pairing signature | One-query universal fresh-message forgery | Public-scalar point transport with pairing-factor compensation | 2046-bit group order, 2048-bit field | 2.35 s transport, 17.5 MB peak, 1 worker | Verified; independently AI-reproduced |
| [Yagisawa quaternion signature](attacks/yagisawa-order-four/) | 2010/352 final | Multivariate quaternion-ring signature | Zero-query fresh-message forgery | Order-four challenge orbit and a vanishing homogeneous perturbation | `d=2`, `r=3`, `m=448`, 21-bit `q` | 1.79 ms forge; 113 s full setup/control; 19.5 MiB, 1 worker | Verified; independently AI-reproduced |
| [Random-split St-Gen](attacks/random-split-stgen/) | 2016/391 | Random-split Staircase-Generator code signature | Zero-query existential fresh-message forgery | Verification-first affine cancellation in the public valid-error relation | PS1 and PS2 | At most 1.867 ms forge; 20.5 MiB peak, 1 worker | Verified; independently AI-reproduced |
| [GLYPH](attacks/glyph/) | 2017/766 final v3 | Ring-LWE/GLP lattice signature with K-floor compression | Zero-query fresh-message forgery | Strict-interior K-floor fixed point | `m=2048`, `n=1024`, `q=59393`, `B=16383`, `omega=16` | 0.077 ms median forge; 52.5 MiB peak, 1 worker | Verified; independently AI-reproduced |
| [TOT](attacks/tot/) | 2013/771 | Multivariate quadratic trapdoor-inversion signature | Zero-query existential raw-vector forgery | Classical signature-first/no-message public-map evaluation | `q=2`, `n=128`, `d=6`, `t=64` | 5.36 ms forge; 19.0 MiB peak, 1 worker | Verified; independently AI-reproduced |
| [Full-Distance Syndrome Decoding](attacks/full-distance-syndrome-decoding/) | 2023/1956 | Structured binary syndrome-decoding signature | One-query fresh-message forgery | Public preserved-column recovery and 25-bit weight correction | Level I `(1600,400,125,5,25,343)` | 0.627 s primary attack; 19 MiB peak, 1 worker | Verified; independently AI-reproduced |
| [SSD](attacks/ssd/) | 2022/1698 | Binary syndrome-decoding signature | Zero-query existential fresh-message forgery | Public systematic completion into the accepted weight interval | Standard SSD1760 `(1760,242,502,484,11,440)` | at most 0.054 s attack per key; 24,576 KiB peak, 1 worker | Verified; independently AI-reproduced |
| [HPPK DS](attacks/hppk-ds/) | 2023/1768 | Polynomial/multivariate signature over dual hidden rings | Zero-query universal fresh-message forgery | Four all-zero `(F,H)` pairs annihilate Equation (28) | All 3 target rows and all 15 benchmark rows | 0.34 s source run; 7,680 KiB peak, 1 worker | Verified; independently AI-reproduced |
| [Jevil](attacks/jevil/) | 2026/1103 rev. 4 | Few-time polynomial/zk-WHIR signature | Equivalent signing-state recovery with fresh-message forgery | Authenticated width-four openings and four-row Reed--Solomon interpolation | `n_star=1023`, `c=4` | 641 queries; 486.90 s recovery; 143,756 KiB peak, 1 recovery worker | Verified; independently AI-reproduced |
| [EagleSignV3](attacks/eaglesignv3/) | 2024/1234 rev. 2 | Fiat--Shamir-with-aborts lattice signature | Ternary secret and equivalent signing-key recovery with fresh-message forgery | Public-`r` centered-wrap labels and ternary feasibility | Paper-level Ring-L2 `(1,1,1024,59393,16,1,16,16384,16384)` | 40,000 signer outputs; 296.09 s independent pipeline; 221,272 KiB peak, 1 worker | Verified; independently AI-reproduced |
| [DualMS 2.0](attacks/dualms-2/) | 2026/1941 retained current body | Rounded two-round Fiat--Shamir lattice multisignature | Public-key-only fresh-message forgery | Zero responses and verifier-hint absorption of reconstruction | Rounded Table-6 `n=32` and `n=1024` | 4 and 1 `Hsig` queries in the independent reproduction; 28.16 s, 252,432 KiB peak, 1 worker | Verified; independently AI-reproduced |
| [FABS](attacks/fabs/) | 2026/022 current | Pairing-based key-policy attribute-based signature | One-H0-query, zero-signing-query universal fresh-message forgery | Public satisfying witness and Schnorr-style response programming | Figure 1 KP-ABS, 100-attribute all-AND endpoint | 1 `H0` query; 0 signing queries | Verified; independently AI-reproduced |
| [Iceberg](attacks/iceberg/) | 2026/1757 v1 | Nested threshold MuSig2 over replicated secret sharing | Group signing-key recovery with fresh-message BIP340 forgery | Same-message context splitting and a three-response linear solve | `t=2`, `n=4`, `mu=3`, `nu=2`, secp256k1 | 3 signing queries; 0.95 s wall independent replay; 15,360 KiB peak, 1 worker | Verified; independently AI-reproduced |
| [BLS DS2 (Definition 33)](attacks/bls-2p-aiso-as/) | 2026/1394 retained current | BLS two-party signature with direct public-key aggregation | Zero-query fresh-message forgery against Definition 33 | Rogue-key cancellation after the honest-key reveal | BLS12-381 paper-linked G1-public-key/G2-signature profile | 0 signing queries; 1.164 s checks; 102.98 s clean build-and-run; 400,048 KiB peak, 1 worker | Verified; independently AI-reproduced |
| [CUBE](attacks/cube/) | 2026/920 initial/current | Partially blind BBS credential proof | Zero-query fresh-message forgery | Identity proof points and zero responses | BN254 five-word source and paper-complete profiles | 0 signing queries; 0.03 s; 2,048 KiB peak, 1 worker | Verified; independently AI-reproduced |
| [DSS-MS](attacks/dss-ms/) | 2026/041 current landing-visible body | Dynamic sanitizable signature with multiple sanitizers | Global sanitizer-key recovery with fresh-message forgery | Public cross-Join repeated-common-factor GCD | BLS12-381/SHA-256, `n=3000`, `Join(+20)` | 1 valid signature; 7/8 one-Join independent successes; 372.77 s, 27,136 KiB peak, 1 worker for all eight trials | Verified; independently AI-reproduced |
| [Constant-Size LRS](attacks/constant-size-lrs/) | 2025/1174 rev. 2 | Pairing-based linkable ring signature with KZG-backed SMA | Zero-query fresh-message false-membership forgery | Orient 254 valid KGO key pairs after the base challenge to cancel the missing SRS coefficient | BN254, `n=m=1024`, ccGro16, CPlink, optimized SMA | 1.16 s independent attack-only run, 18,856 KiB peak, 1 worker | Verified; independently AI-reproduced |
| [Higher-Bit Approximate-ISIS](attacks/higher-bit-approx-isis/) | 2022/1144 | Lattice hash-and-sign with higher-bit approximate trapdoors | Zero-query fresh-message forgery on a constant fraction of honest keys | Invert the exact-uniform compressed public block modulo 32 and solve a ceiled target | Matrix Construction 1, TW-1 and TW-2 | 0.27 s TW-1; 1.08 s TW-2; 59,388 KiB peak, 1 worker | Verified; independently AI-reproduced |
| [D-James](attacks/d-james/) | 2026/1650 cited source at `4328ab3` | HFE-minus-IP with Dragon bilinear terms | Zero-query public-only equivalent signer and fresh-message forgery against the homogeneous source endpoint | Hidden matrix-Gabidulin recovery and rank-metric HFE-IP completion | `d-james-128-q5` source profile; printed revision 7 excluded | 323.254 s summed stage wall; 250,880 KiB peak, 1 worker | Verified; independently AI-reproduced |

## Conditional and algebraic findings

These packages preserve reproducible research and the original evidence, but
the findings do not currently satisfy the complete-target verification gate
and are not counted in the verified-attack total.

| Scheme | ePrint | Family | Result | Technique | Parameters | Cost | Status |
|---|---|---|---|---|---|---|---|
| [Sphinx-in-the-Head](attacks/sphinx-in-the-head/) | 2024/649 frozen PDF | Fully dynamic group signature from symmetric primitives | Conditional zero-extension retargeting identity | Unframed message/randomizer boundary under an outer-H1 E.2 dispatcher | TEST2 typed model | 0.015 s typed-model replay, 21,504 KiB peak, 1 worker | Conditional finding; not counted as verified attack |

## Known attack exclusions

Twelve catalog records are excluded by prior public attacks or substantive
exact-target cryptanalysis:

- ATLAS (ePrint 2026/2323) is the published form of MORNING-ATLAS/NGCC
  sign-15, for which a practical ATLAS-128 equivalent-key recovery with
  fresh-message forgery is already public.
- CMSS (ePrint 2006/320) has an exact-target analytical universal forgery in
  Section 5.1.3 of Aymeric Genet's 2017 EPFL thesis. The attack requires
  induced faults while constructing a non-top CMSS subtree. The thesis's
  practical voltage-glitch demonstration was performed on SPHINCS-256, not
  the archived original CMSS implementation; the explicit CMSS analysis still
  controls this campaign's attack-history gate.
- Ye's temporary-key lattice signature (ePrint 2021/002) has a publicly
  acknowledged exact-target structural cryptanalytic failure. The target
  author's direct successor, ePrint 2022/097, states that the structured-response
  defense against quadratic statistical attacks fails and explains the
  product-statistic mechanism. No public practical endpoint was located, but
  this substantive exact-target analysis controls the campaign's history gate.
- Spinel (ePrint 2026/221) has public deterministic collisions and second
  preimages in its variable-length byte-to-trit encoding. An unchanged-signature
  substitution follows if `H_msg` uses Spinel; that consequence remains
  conditional because the paper does not separately pin down `H_msg`.
- D-HFELL' (ePrint 2026/404) has exact-target structural cryptanalysis that
  lowers claimed MinRank rows and removes the exact-one LL' hardening. No
  complete practical signing endpoint is reported.
- VWZ tensor signature (ePrint 2025/624) has a public `O(k^3)` public-key-only
  fresh-message forgery against its rank-one three-dimensional verifier, with
  36/36 reported successes. The later rank-two successor is distinct.
- ESIGN-D (ePrint 2002/074) was already identified by Leurent and Nguyen as
  existentially forgeable from any hash collision. This exclusion covers the
  fixed-SHA-1 profile, not a profile using a collision-resistant replacement.
- GPS (ePrint 2021/1020) has public exact-row parameter cryptanalysis lowering
  all four advertised 128-bit estimates. The best displayed estimate remains
  above `2^45` and supplies no campaign-qualifying practical endpoint.
- SPHINCS-Simpira (ePrint 2017/645) retains the SPHINCS-256 construction and
  parameters affected by the public multi-target attack, compromising its
  claimed 128-bit post-quantum profile. No full-round Simpira v2 break is claimed.
- RingSLIP (ePrint 2026/889) inherits public equivalent-key recovery against its
  exact HAWK-512 component, and its verifier gives a direct one-query
  fresh-message transfer. The roughly `2^108` estimate is above `2^45`.
- SPRITZ (ePrint 2026/945) descends under the same ePrint identifier from the
  initial Threshold PRISM revision, for which public work recovers secret signing
  shares. The September repair is not claimed broken.
- UOV-San (ePrint 2026/827) uses the exact Level-V UOV component with public
  hidden-oil-subspace key recovery and a direct sanitizer-signing transfer. The
  estimate is about `2^223`; Levels I and III are not claimed broken.

## Completed audits without a practical attack

| Scheme | ePrint | Scope | Disposition |
|---|---|---|---|
| ECLIPSE | 2026/2312 v2 | Paper-level ordinary signature and shared-key specification delta; exact implementation unavailable | No practical signing compromise; source/composition recheck if released |
| ASTRA-Sign | 2026/1290 v2 | Exact QC-MDGM parameter and recovery screens | Best memory-feasible routes remain infeasible |
| miniMEDS | 2026/1323 v1 | Paper and pinned source, including MEDS attack transfers | Source/paper mismatch found; no signer or forgery |
| Lithium | 2026/1790 v1 | IRS, transcript, DSD, and encoding paths | Challenge-index margin loss remains infeasible |
| UFOs | 2026/1607 v1 | Hardened exponent schedules and predecessor transfer | No practical transfer to the replacement schedules |
| FALCON++ | 2026/2226 v1 | Both advertised rows; sampler moment and recovery studies | No practical basis or signing recovery |
| SOLMAE | 2026/817 v1 | Both full rows; sampler, verifier, and NTRU recovery studies | No practical current-design signing compromise |
| HFE-IP-minus | 2024/1706 v2 | Primary HFEfIP-128 row under a reviewed research-profile completion | No practical signer; exact implementation unavailable |
| Plover | 2024/401 v1 | RLWE and NTRU variants, including a `2^20`-signature study | No practical completion or forgery |
| KuMQuat | 2024/490 v3 | Paper binding and four size-matched Level-I source profiles | No practical witness recovery or forgery |
| MandaRain | 2024/490 v3 | Rain-3/Rain-4 relations and transcript routes | No practical key recovery or forgery |
| SPECK | 2025/923 v2 | Five Low source profiles and the paper-only High family | No practical secret permutation or forgery |
| Loquat / Loquat* | 2024/868 v1 | Intended paper design across Legendre, FRI/BCS, binding, and Griffin routes | No practical faithful-design signing compromise |
| BPORS-C+BFP | 2026/2374 v1 | Complete Section 3.5 standard-128f profile | No practical complete-profile signer or forgery |
| CAPSS-Poseidon-3 Default | 2025/061 current | Exact current Poseidon-3 Default row; proof algebra, transcript binding, and primitive transfer | No practical secret, equivalent witness, or fresh-message forgery |
| NTRU+Sign-972 | 2025/612 current | Exact 193-bit row; relative norms, CRT/challenge structure, transcript binding, and rejection leakage | No practical secret, equivalent signer, or fresh-message forgery |
| NIC signature | 2026/1573 v1 | Exact Level-I core relation, wrapper reconstruction, and public structural and solver routes | No practical witness recovery, equivalent signer, or fresh-message forgery |
| SPHINCS-PE | 2026/1708 v1 | Paper-level, source-independent standard 128f at `q_use=2^8`; advertised source unavailable | No practical signer or forgery; reopen on a material specification/source change or a concrete route within `2^45` work |
| MR-DSS | 2022/973 current | Ordinary Category-I clean-room profile; systematic MinRank and invariant protocol routes | No practical signer or forgery; optimized response profile remains underspecified |
| CUTS | 2026/2455 v1 | Standalone base `cuts-128-smallest` under at most two ordinary signing queries; CUTS+C excluded | No practical signer or forgery; independently checked selector bound remains above the `2^45` campaign gate |
| K-LMS | 2026/2372 v1 | Exact principal `n=32,h=10,w=4,L=1` endpoint at source commit `58be56d022422f2f58c15c3542a6fbc930686086`; correct stateful operation; LSH and CHAM-/LEA-/ARIA-TDM mappings kept separate | No practical signer or forgery; reopen only under the listed exact full-round, binding, revision/vector, or prior-art conditions |
| SigRPO-LDR | 2024/1553 current v2 | Exact Goldilocks `D=2048,q=85,e=3,m=58` LDR profile at source commit `99304c22e3ed384d0e227b670d1d7465ed7c4e98`; RPO and Blake3 BCS endpoints kept separate | No practical signer or forgery; exact RPO quotient-leaf defect remains nonqualifying because no DEEP/Horner signing bridge was found |
| ANSA-IBS | 2026/2134 current 2026-10-12 revision | Paper-level external-message IBS-1 at `N=1536`, `q=8380417`, challenge weight 27, and `ZBOUND=2018750`; claimed artifact unavailable | No practical signer or forgery; closest ordinary-RSIS diagnostic is about `2^50` and has no reverse signing bridge |
| Round-Optimal Pairing-Free Blind Signatures | 2026/091 v1/current | Intended Scheme2 relation with P-256 Nyberg--Rueppel issuance, 32-byte SHA-256 map, T-256, Spartan issuance, and R1CS-IPA final proof at source commit `f040bd34004c17fa475cb03e481e94101a98e886` | No practical design-level signer, fresh-message forgery, or one-more forgery within `2^45`; implementation security is outside this public disposition |
| edaBitE Blind Signature | 2026/2473 initial/current | Paper-level base single-issuer ML-DSA-44 profile with edaBitE conversions and general ORAM; issuer-hiding extensions excluded | No practical one-more forgery or reusable signer; reopen for exact source conformance or a qualifying new route |
| ModFalcon | 2019/1456 current v4 | Paper-level ModFalcon-2-512 at `R=Z[x]/(x^512+1)`, `q=12289`, `rho=1512`; SR and conservative KR profiles kept separate | No practical signer or forgery; reopen for an exact completion-row signing bridge, authoritative current endpoint, or another full-row route within `2^45` work |
| Lattice SEP | 2024/131 current major revision | Exact `LSEP-2024-131-SOURCE-M10-v1` ordinary source endpoint at commit `e0b750bdff26cc4d3cc9cf49921314bd0fa6c2e7`; fixed 320-byte binary-vector messages and source `B1'` cutoff | No practical signer or forgery; non-injective source tags are outside correct unique-tag operation, and the sampler correction remains a proof limitation without a signing consequence |
| Aerie | 2026/2501 initial/current | Exact `AERIE-F512-V1-PER-RECORD-N32768-v0.2.0` released per-record-salt Falcon-512 aggregate verifier at 32,768 records; Aerie `v0.2.0` and pinned Akita | No practical signer or fresh-record aggregate forgery; the raw-SHAKE chosen-key alias remains type-separated and has no signing bridge |
| Robust ECDSA Threshold Signing at Scale | 2026/2493 v1 | Exact paper profile `ROBUST-ECDSA-2026-2493-SECP256K1-SHA256-N88-T29-PAPER-v1` at `n=88,t=29`; intended agreement and ordered single-use presignatures; author benchmark excluded | No qualifying intended-design signer or forgery; the literal 30-versus-31 release mismatch and same-presignature two-view key recovery are real but nonqualifying under the stated agreement, single-use, and freshness rules |
| Concurrently Secure Compact Blind Signatures from Module-SIS | 2026/1690 v1/current | Exact paper-static profile `MSIS-CBS-2026-1690-N1536-M4608-Q1013921281-GAMMA2.5-PAPER-v1`; full-vector verifier; linked estimator unavailable | No practical signer, fresh-message forgery, or pairwise-distinct one-more forgery; the `B>q` reduction defect and rejected-round valid signatures remain nonqualifying |
| FALCON with message recovery (FALCON-MRM) | 2026/420 paper v1/current | Exact paper-static profile `FALCON-MRM-2026-420-N512-Q12289-L19-G15-MAXREC-M2EMPTY-PAPER-v1`; native Algorithm 4 at `n=512`; no author source or KAT | No practical signer or fresh native-message forgery; signature-first candidates face `q^19`, while hash-first candidates require a full Falcon short preimage |
| smklhs | 2026/1370 initial/current | Base Figure 4 at the claimed BLS12-381 setting, exactly two distinct honest signers, weakly adaptive predeclared queries, and the literal Figure 4 plus Figure 3 verifier; paper-static | No practical signer or accepted false/fresh aggregate; the literal challenge-scaled proof statements generically reject honest nonzero multisigner outputs |
| BRaccoon | 2026/1084 current 2026-09-25 | Current Table-3 `Q_s=2^32` paper-static object, four-move issuance protocol, and literal Figure-5 external-message verifier; parameter-certificate source only | No practical signer, fresh-message forgery, or one-more forgery; floor-rounding proof/certificate mismatch is nonqualifying and full-query H-MLWE regression is outside the practical envelope |
| Practical c-STS Construction 2 | 2026/1820 current | Full BLS12-381 `N=2^20`, `n=1024`, `t=512` paper profile and ordinary lifecycle | No practical signer or forgery; fixed-support algebraic endpoint fails support timing |
| ARES | 2026/130 v2 | Paper-level `n=5,t=2,ell=1`, secp256k1/SHA-256 profile and submitted integer-lift route | No practical signer or forgery; the working conditional recovery requires an unreduced response excluded by the paper's `Z_q` semantics |
| Wombat | 2026/928 preserved 37-page body | Intended Wombat-LESS `(70,70)`, `alpha=1` and literal `(49,147)`, `alpha=3` control; explicit-`z` verifier; paper-static | No practical signer, fresh-message forgery, or one-more forgery within `2^45`; no Wombat source or KAT located |

### Audit summaries
ECLIPSE (ePrint 2026/2312 v2) remains a bounded paper-level audit. Its
2026-10-14 version and history refresh found no prior public exact-target attack
and confirmed that ordinary Sign/Verify, wire format, and primary rows are
unchanged from v1 apart from domain labels. The added MIKE/ECLIPSE shared-key
mode leaves an open joint-security question but supplies no concrete practical
signing route. Earlier structured-primality, scalar-verifier,
canonical-encoding, derived-key, and deterministic-stream screens found no
full-parameter signing compromise. The cited implementation remains private,
so exact source and composition checks remain reopening conditions.

ASTRA-Sign (ePrint 2026/1290 v2) completed a scoped audit with no practical
signing compromise. QC-pooled transcript statistics, sparse-ratio and CRT
recovery, exact coordinate descent, and refined q-ary PGE/GBA/dissection
estimates all screened negative under the project gate. Its only nominal
sub-128 list-work point requires about `2^126.90` stored entries, and
memory-feasible variants remain above `2^132.85` elementary work.

miniMEDS (ePrint 2026/1323 v1) completed a scoped audit with no practical
signing compromise. Its source accepts internally dependent, Scale-compatible
walks that paper Algorithm 6 rejects, but full-dimension controls retained
key-dependent canonical forms and supplied no dual response or fresh-message
forgery. Direct transfers of the public MEDS and tensor/MCE attacks remained
impractical at the exact parameter sets.

Lithium (ePrint 2026/1790 v1) completed a scoped audit with no practical
signing compromise. Its mode-260 challenge sampler uses one-byte indices at
degree 512, making 198 challenge positions unreachable and lowering a generic
zero-response target-preimage forgery to about `2^203.66` message trials. This
is a specification-level claim-margin failure, but it remains computationally
infeasible and is not classified as a successful attack by this project.

UFOs (ePrint 2026/1607 v1) keeps the publicly attacked Frobenius-UOV
construction but replaces the exponent schedules used by the known forgery.
The predecessor attack was reproduced at reduced characteristic, then the
replacement Level-I schedule was exhaustively screened under the published
attack model. No practical full-parameter signing compromise was found. The
catalog preserves the attacked lineage and a narrow recheck for the unpublished
hardening analysis.

FALCON++ (ePrint 2026/2226 v1) completed a scoped audit of both advertised
rows with no practical signing compromise. Two of 16 ordinary V-117 keys
falsified the stated support-wide `tau_B <= 1` premise and showed near-total
correction clipping. Independent full-row moment and recovery studies did not
turn that calibration failure into an attacker-visible NTRU basis, equivalent
signer, or fresh-message forgery.

SOLMAE (ePrint 2026/817 v1) completed a scoped audit of both full parameter
rows with no practical current-design signing compromise. The audit replayed
20,480 accepted signatures, screened verifier algebra, and profiled 8,192
completed keys. Ordinary-signature sampler tests and NTRU recovery estimates
produced no secret key, publicly constructible equivalent signer, or efficient
fresh-message forgery.

HFE-IP-minus (ePrint 2024/1706 v2) completed a bounded audit centered on the
HFEfIP-128 row under a reviewed research-profile completion. Public polar,
DGS, MinRank, residual, radical, pencil, and related-HFE transfer routes did
not yield a practical signer. No exact author implementation or known-answer
test was available, so this is a row-level campaign closeout rather than a
security proof or an exhaustive result for all eight rows.

Plover (ePrint 2024/401, operational v1 pin) completed a scoped audit of its
RLWE and NTRU variants with no practical signing compromise. The implemented
row retained material paper/source decomposition, proof-support, and verifier
caveats. Bounded RLWE completion closed negative, while a `2^20`-signature
NTRU study found reproducible public joint moments but no practical phase
recovery, short affine completion, equivalent signer, or fresh-message
forgery.

KuMQuat (ePrint 2024/490 v3) completed a bounded audit under its ordinary
randomized signing model. Paper-level binding and the four size-matched
Level-I profiles in the observed pre-v3 source were reviewed. Direct
hidden-seed routes remained above `2^121` work, tested MQOM and grouping
transfers did not apply, and no MQ preimage, equivalent signing witness, or
efficient fresh-message forgery was obtained. Source-to-v3 conformance remains
a stated caveat.

MandaRain (ePrint 2024/490 v3) completed a bounded audit of Rain-3 and Rain-4
under ordinary randomized signing. The reviewed relations bind any accepted
witness to an actual key preimage, and no transcript route removed the fresh
VOLE mask. The best located Rain-3 route costs about `2^160.6` equivalent Rain
evaluations, no located Rain-4 method beats exhaustive search, and no practical
key recovery, equivalent signer, or fresh-message forgery was obtained.

SPECK (ePrint 2025/923 v2) completed a scoped audit of all five source-supported
Low profiles and the paper-only High family. The most optimistic generic
code-equivalence transfer remains about `2^120.12` modeled operations for Low
with prohibitive storage, and the reviewed PECK/PKP and transcript routes did
not produce a practical secret permutation, reusable signer, or fresh-message
forgery. The conclusion is bounded by the absence of an exact High
implementation or author-bound v2 source release.

Loquat and Loquat* (ePrint 2024/868 v1) completed a scoped intended-design
audit with no practical signing compromise. Review of the cumulative
transcript and all-fold verifier closed the fixed-random-point Legendre,
FRI/BCS, binding, and Griffin routes without a practical endpoint. The
strongest retained paper findings are proof-margin caveats and infeasible
transfers; no secret, equivalent signer, or efficient faithful-paper-verifier
forgery was obtained. The pinned proof of concept materially differs from the
paper and does not establish the design result.

BPORS-C+BFP (ePrint 2026/2374 v1) completed a bounded audit of its complete
Section 3.5 standard-128f profile. Exact coverage, counter and address
grinding, disclosure accumulation, pruning and proof binding, and composition
routes yielded no practical secret key, equivalent signer, or fresh-message
forgery. Joint address/encoding sampling prevents fixed-instance screening
from carrying into the complete profile, and the addressed WOTS+/hypertree
wrapper authenticates the reconstructed bottom key. No author implementation
or concrete primitive suite is available, so implementation conformance
remains a reopening condition.

CAPSS-Poseidon-3 Default (ePrint 2025/061, current 2026-09-10 revision)
completed a bounded audit of the exact 19,616-byte Default row with no
practical signing compromise. The review found inconsistent capacity
definitions, one implying a generic collision boundary near `2^126.798`, and an
underdetermined interpolation step, but neither yielded a secret, reusable
signer, or fresh-message forgery. No authoritative current-row implementation
was available. Reopen if an implementation or revision resolves those gaps, or
if a concrete primitive, interpolation, or composition route reaches the
campaign bound.

NTRU+Sign-972 (ePrint 2025/612, current 2025-12-17 object) completed a
bounded audit of its exact `(n,q,sigma,tau,d)=(972,9721,260.96,38,8)` row.
All three order-two relative norms, the order-three descent, CRT and challenge
structure, message and transcript binding, direct-forgery routes, and a
4,096-signature first-order rejection-leakage screen produced no practical
secret key, equivalent signer, or ordinary-verifier fresh-message forgery.
The strongest residual norm route, for `x -> -x^-1`, still leaves about `2^62`
heuristic candidates after the identified mod-4 filter and supplies no planted-
vector recognizer, norm factorization, or short lift. This is a bounded
campaign closeout, not a security proof, and should be revisited only when one
of those missing steps or another complete fresh-signing route becomes
practical.

NIC signature (ePrint 2026/1573 v1) completed a bounded paper-level audit of
the Level-I `(k,n,w)=(210,1050,350)` core with no practical signing compromise.
Two full-parameter XOR-SAT lanes reached their five-minute limits without
finding a witness, and the strongest exact reduction still leaves about
`2^116.951` marginal candidates. The paper supplies neither an implementation
nor a fully specified wrapper or encoding. Reopen if authoritative artifacts
fix those semantics, non-random key structure becomes exploitable, or a
concrete full-row solver enters the `2^45` campaign bound.

SPHINCS-PE (ePrint 2026/1708 v1) completed a bounded paper-level audit of the
standard 128f row with `q_use=2^8` and no practical signing compromise. The
reconstructed verifier binds the prepared certificate and online opening in one
address space. Even after the advertised preparation and signing budgets,
pooled FORS coverage is about `2^-130.70`, leaving a `2^45` digest grind near
`2^-85.70` success. The author repository was unavailable. Reopen if
implementation evidence changes verifier semantics or a concrete bias,
state-use issue, or primitive break supplies a fresh-message route.

MR-DSS (ePrint 2022/973, current 2022-09-21 revision) completed a bounded
audit of the ordinary Category-I row
`(lambda,q,m,n,k,r,tau,s)=(128,16,16,16,142,4,128,256)` under a reviewed
clean-room profile. The best optimistic generic equivalent-witness estimate
was about `2^155.61` bit operations, while invariant cut-and-choose routes
bottomed out at the exact `2^128` soundness boundary. The paper does not fully
specify the optimized response seed, commitment openings, or wire rules, so
the review used a conservative beta-independent completion and makes no
author-implementation compatibility claim. No practical secret recovery,
equivalent signing witness, or efficient fresh-message forgery was obtained.
Reopen after an authoritative implementation, test vector, clarification, or
revision fixes the optimized-response semantics; after a concrete
full-parameter MinRank recovery or public weak-key route enters the `2^45`
campaign region; or when new exact-target prior art appears.

CUTS (ePrint 2026/2455 v1) completed a bounded audit of standalone base
`cuts-128-smallest` at `(n,h,w,L,S,r,s)=(16,15,5,88,176,0,0)`, with at most
two ordinary signing queries; CUTS+C was excluded. Independent exact
arithmetic proves `lambda_2 > 101.25` and `(2^45+1)p_2 < 2^-56`. The paper's
stronger 128.6-bit certificate was not independently reproduced. The direct
two-disclosure, selector, primitive, seed, address, transcript, tree, and
chain routes yielded no secret-key recovery with fresh signing, equivalent
signer, or accepted fresh-message forgery. This is a bounded campaign result,
not a security proof. Reopen on a selector, source, or parameter change; a
concrete `rho`, transcript, or SHAKE failure; a defect in the independent
bound; or an exact full-row endpoint within two signing queries and at most
`2^45` work.

K-LMS (ePrint 2026/2372 v1) completed a bounded source-backed audit of the
principal `n=32,h=10,w=4,L=1` endpoint with no practical signing compromise. A
reachable `D_MESG` length extension changed the digest, and all three Tandem-DM
verifiers rejected unchanged signatures; no LM-OTS signing bridge survived the
checksum. Conformance remains limited by the underdefined Tandem-DM byte
dialect and the absence of an independent endpoint vector. Reopen if a
practical LSH or Tandem-DM route gains an LMS signing bridge, a padding or
domain alias appears, or authoritative source evidence changes the endpoint.

SigRPO-LDR (ePrint 2024/1553 current v2) completed a bounded source-backed
audit of the Goldilocks `D=2048,q=85,e=3,m=58` LDR profile with no practical
signing compromise. Its RPO endpoint has efficient chosen-digest quotient-leaf
preimages and multicollisions, but substituted openings still failed the
required DEEP/Horner condition; the defect does not transfer to the separately
reviewed Blake3 endpoint. Reopen if a sub-`2^45` constrained opening or
transcript route supplies that missing condition, or if a material source,
parser, profile, or prior-art change alters the result.

ANSA-IBS (ePrint 2026/2134, current 2026-10-12 revision) completed a bounded
paper-level audit of the ordinary IBS-1 profile with no practical signing
compromise. The closest observation, an approximately `2^50` auxiliary RSIS
diagnostic, follows from two already-valid same-commitment forks but gives no
reverse construction to an accepted transcript. The claimed author artifact was
unavailable and several hash and wire encodings remain unspecified. Reopen if a
concrete RSIS, BMST, annular, weak-challenge, or symmetry route gains a signing
bridge, or authoritative artifacts materially change the profile.

Round-Optimal Pairing-Free Blind Signatures (ePrint 2026/091 v1/current)
completed a bounded audit of the intended Scheme2 relation with no practical
key recovery, equivalent signer, fresh-message forgery, or one-more forgery.
Exact reblinding only simulates concurrent issuance, while the strongest
generic collision, claw, nonce, and proof routes remain at roughly `2^125` work
or more. The repository lacks a canonical outer decoder and full-scheme
known-answer vector. Reopen if a concrete message-map, nonce, group, proof, or
commitment route enters `2^45`, or if authoritative semantics materially
change.

edaBitE Blind Signature (ePrint 2026/2473) completed a bounded paper-level
audit of the base single-issuer ML-DSA-44 profile with no practical signing
compromise. Omitting the paper's unverified eight-bit grinding credit leaves
estimated generic soundness near `2^-120.38`. A stated extraction mismatch is
resolved only by the intended requirement that the 256-bit mask be fixed or
extractably bound before hashing. The advertised artifacts were inaccessible.
Reopen if authoritative source permits post-hash mask correction or omits
required binding, or if a concrete proof-system route reaches the campaign
bound.

ModFalcon (ePrint 2019/1456, current 2024-11-01 revision) completed a bounded
paper-level audit of ModFalcon-2-512 with no practical signing compromise. The
most favorable corrected signature-recovery estimate is about `2^192.72`
classical work, while published table and theorem conditions do not match the
concrete row. The key-recovery profile is underdefined; nonunit denominators
expose a correctness gap but no accepted-signature bridge. The available source
implements only the generic construction. Reopen if authoritative endpoint
semantics or vectors expose a sub-`2^45` completion-row, binding, weak-key, or
sampler-leakage route.

Lattice SEP (ePrint 2024/131) completed a bounded source-backed audit of the
standalone stateful M10 profile with no practical signing compromise. A `2^24`
tag scan found many collisions, and same-tag affine identities held, but every
tested candidate failed the source norms or verifier; exploiting scheduled
reuse would also violate the paper's unique-tag operation. A small successor
sampler-margin discrepancy produced no leakage or signing consequence. Reopen
if a norm-compatible tag, message-map, factor, or sampler route reaches `2^45`,
or if authoritative state, source, or vector semantics change.

Aerie (ePrint 2026/2501) completed a bounded static audit of the released
32,768-record per-record-salt Falcon-512 aggregate verifier with no practical
signing compromise. A raw-SHAKE encoding alias can be found cheaply while
varying an adversarial key, but the verifier keeps key and target types
separate and the observation gives no short witness or fresh honest-row
forgery; fixing the honest key instead restores a generic 512-bit preimage
task. Reopen if that alias gains an honest-row signing bridge, a practical
Akita false-statement route appears, or authoritative source, wire, or profile
semantics materially change.

Robust ECDSA Threshold Signing at Scale (ePrint 2026/2493 v1) completed a
bounded audit of the intended `n=88,t=29` secp256k1 profile with no qualifying
practical attack. Literal Protocol 1 releases shares before its formal `t+2`
authorization boundary, and two demonstrations recovered the key from
conflicting views, but that route violates the construction's stated message
agreement and atomic single-use presignature rules. Reopen if authoritative
semantics make the reproduced execution conforming, or if a concrete route
defeats those rules and yields key recovery or a fresh-message forgery within
`2^45`.

Concurrently Secure Compact Blind Signatures from Module-SIS (ePrint 2026/1690
v1) completed a bounded paper-static audit of the full-vector profile with no
practical signer, fresh-message forgery, or pairwise-distinct one-more forgery.
Setting `y=0` can expose valid signatures from rejected rounds, but all remain
bound to the same message. Literal `MSIS_B` is also trivial because `B>q`, yet
the resulting vector exceeds the verifier bound and gives no signer. Reopen if
pinned implementation semantics expose cross-state transfer or a sub-`2^45`
short preimage for a fresh syndrome.

FALCON with message recovery (ePrint 2026/420) completed a bounded paper-static
audit of the native Falcon-512 maximal-recovery profile with no practical
signing compromise. Signature-first candidates must hit one prescribed value in
`q^19`; hash-first candidates instead require a full random-target Falcon short
preimage. Sleeping-Falcon transfer also lacks the required exact target
repetition under fresh salts. No author source or target-specific known-answer
vector was available. Reopen if a public preimage method, hash relation,
ordinary sampler repetition, or authoritative codec and padding profile
supplies a fresh native-message forgery within `2^45`.

smklhs (ePrint 2026/1370) completed a bounded paper-static audit of the
two-signer base BLS12-381 profile with no practical signing compromise. The
printed outer proof scales honest contributions by a Fiat--Shamir challenge
while its inner verifier uses an all-ones vector, so ordinary nonzero
aggregates generally fail; this is a material correctness and proof gap. A
complete false-zero forgery still requires a target-group discrete logarithm,
estimated near `2^127.43`. Reopen if a practical group relation, proof attack,
hash weakness, or authoritative revision turns the defect into accepted fresh
or false signing.

BRaccoon (ePrint 2026/1084, current 2026-09-25 revision) completed a bounded
paper-static audit of the Table-3 `Q_s=2^32` profile with no practical signing
compromise. Literal floor rounding conflicts with the strict half-width proof
relations, but the relation remains single-valued where defined and the
verifier is not relaxed. The strongest key-recovery bridge needs essentially
`2^32` complete sessions, about `2^48.524` scalar updates, and roughly 3.3 PiB
of transcripts. Reopen if lower-sample regression, a verifier or flooding
bypass, or authoritative rounding, source, or profile changes produce a
sub-`2^45` signing endpoint.

Practical c-STS Construction 2 (ePrint 2026/1820, current major-revision body dated 2026-09-10) completed a bounded audit of the full BLS12-381, `N=2^20`, `n=1024`, `t=512` paper profile with no practical signing compromise. A sealed full run confirmed a fixed-support affine construction accepted by the unchanged six-equation verifier on two fresh messages, but ordinary registration fixes corrupt rows before the random committee is known. The required support occurs with probability about `2^-5345.98`; the reviewed support-adaptive configuration needs 474,499 nonzero rows, about 23.88 TB of logical hints, and an estimated 5.54 four-worker years. Reopen only for an evidenced ordinary lifecycle supplying the required timing, a full support-adaptive attack within the campaign limits, or a separately reviewed parameter profile.

ARES (ePrint 2026/130 v2) completed a bounded paper-level audit of the `n=5,t=2,ell=1` secp256k1/SHA-256 profile. The submitted interval route recovers the key and enables fresh ECDSA signing only if RoutB sends an unreduced integer response. The appendix instead types the response operands in `Z_q`; ordinary reduction removes the interval premise. Reopen only if source or a transcript establishes intentional integer-lift behavior; a clarification both mandates that behavior and admits the `t+ell` subset; the recovery extends to the advertised `|S|>=2t+ell` robust set without unknown honest VNIM assumptions; or a practical fresh-signing route survives the reduced response.

Wombat (ePrint 2026/928, preserved 37-page body) completed a bounded paper-static audit of the explicit-`z` verifier at the intended Wombat-LESS `(70,70)`, `alpha=1` row, with the literal `(49,147)`, `alpha=3` row as a control. No practical signer, fresh-message forgery, or one-more forgery was found within `2^45` work. The closest deliberately optimistic concurrency estimate remained about `2^49.18`; verifier-algebra, commitment-reuse, key-mosaic, and public-input LESS routes were higher or lacked a complete signing bridge. The primary row falls outside the theorem's stated `alpha>=2` premise, while printed canonicalization, action-order, and notation issues remain nonqualifying. No Wombat source or KAT was located. Reopen for changed authoritative semantics, a complete qualifying route within `2^45`, or new exact-target prior art.

## Verified attack summaries

[Miraidon-S](attacks/miraidon-s/) (ePrint 2026/997 v4) admits a
public-key-only universal fresh-message forgery because verification accepts
the zero MinRank witness and rank-zero factors without enforcing the stated
nonzero, exact-rank relation. The attack is verified against the uniquely
justified corrected typed-object verifier, where `c0` is the Merkle root and
`c1` is the flat aggregate; literal Algorithm 6 is internally inconsistent.
Independent implementations accepted honest signatures and fresh forgeries
at both printed Level-I values (`k=43` and `k=44`) and at Levels III and V,
while exact-rank and changed-message controls rejected. The pinned author
source has no full signer, full verifier, parser, or wire format, so no
unchanged-author-code or serialized-verifier acceptance is claimed. The
2026-11-30 reassessment also repaired a support-dependent Merkle traversal bug
in the primary public reproducer without changing the attack algebra.

[Bittersweet](attacks/bittersweet/) (ePrint 2026/397 v1) leaks an oriented
strict comparison with a fixed product buffer in every accepted optimized
repetition. Sixteen accepted Level-I `d=32` signatures give 310,752 public
comparisons; intersecting them into 747 modular intervals and solving a
160-row weighted LLL/Babai CVP recovered the complete signing key and enabled
a distinct-message signature. Untouched run-003 and independent fresh-context
run-005 each passed exact 11/11 key comparison, all 747 public interval and
rounded-output checks, and ordinary fresh-signature verification. The result
uses a pinned canonical paper-level realization because no author byte format
or implementation is public. It passed the technical, history,
independent-reproduction, and publication-review gates and is verified.

[Poulakis--Rolland v2](attacks/poulakis-rolland-v2/) (ePrint 2012/134,
revision `20150430:055329`) publishes the scalar representation of every
hash-to-group output. From one ordinary signature, an attacker rescales its
point by a public ratio and a message-dependent power of `g`, while copying
the scalar response unchanged. Full-parameter modified Tate-pairing
implementations accepted fresh-message forgeries at the published 2046-bit
group-order and 2048-bit-field endpoint, including an independent fresh-key
reproduction; strict mutation and subgroup controls rejected. The generic
public-scalar BLS rescaling technique is credited to prior work, and no exact
v2 attack was located in the searches performed as of 2026-10-09.

[Yagisawa's quaternion signature](attacks/yagisawa-order-four/) (ePrint
2010/352, revision `20100627:124304`) lets a signature choose the quaternion
`R` that generates the verifier's challenge points. Setting `R=i` confines
every challenge to the four-point orbit `{1,i,-1,-i}`. For the fresh message
`E=2k`, an attacker publicly composes the public polynomial with left
multiplication by `i` and adds the nonzero homogeneous perturbation
`(x2^13,0,0,0)`, which vanishes on that orbit but makes the verifier's
preliminary inequality pass at `RE=-2j`. Two independent standard-library
implementations generated all 2,240 public coefficients at the claimed
`d=2`, `r=3`, `m=448` row, accepted the zero-query forgery for every challenge
class, accepted an honest signature on the same message, and rejected strict
controls. The report claims no novelty for the general vanishing-polynomial
principle; no exact-target attack was located in searches completed as of
2026-10-09.

[Random-split St-Gen](attacks/random-split-stgen/) (ePrint 2016/391) signs a
raw binary-vector tuple $z=(z_1,z_2)$ and accepts when
$e_i=\sigma G_{i,\mathrm{pub}}+z_i$ belongs blockwise to a public valid-error
relation. A zero-query attacker chooses public valid errors and any $\sigma$,
then solves the same equation for $z$. Characteristic-two cancellation makes
both printed full rows accept, including nonzero-$\sigma$ controls. A 2017
NTNU thesis supervised by target coauthor Danilo Gligoroski confirms that the
raw vectors are the scheme's intended signing and verification interface; the
claim excludes any separately added document-hashing wrapper. The report
credits verification-first existential forgery as a classical technique, and
no exact-target attack was located in searches completed as of 2026-10-09.

[GLYPH](attacks/glyph/) (ePrint 2017/766, final v3) admits a
public-key-only zero-query fresh-message forgery at its complete recommended
row. The attacker sets `z1=0`, hashes the all-zero verifier floor with the
chosen message to obtain `c`, and selects each strictly bounded `z2`
coefficient from `{0,-(K-1),K-1}` so that `K-floor(z2-t*c)=0`. The primary
implementation accepted 64/64 fresh-key forgeries and rejected 512/512
controls; a fresh-context independent implementation accepted another 64/64
and rejected 256/256 controls. The claim covers the final-v3 numerical
paper/source interface because the target defines no portable external
signature wire format. The report makes no general technique-novelty claim
and distinguishes original GLP12's prior same-message malleability. No prior
public substantive attack against final-v3 GLYPH was located in searches
completed through 2026-10-13.

[TOT](attacks/tot/) (ePrint 2013/771, sole publicly exposed revision) signs a
raw vector $M\in\mathbb F_2^{128}$ and accepts exactly when the public
quadratic map satisfies $P(\sigma)=M$. A zero-query adversary chooses a
nonzero signature vector, computes $M=P(\sigma)$, and outputs the resulting
fresh pair. The message lies in the public map's image and is therefore
honestly signable. Primary and separately written fresh-context
implementations passed at the same-inventors recommended
`q=2,n=128,d=6,t=64` row, with all controls rejecting. The claim excludes
preselected vectors and any separately added document-hashing wrapper. The
signature-first/no-message technique is classical and no novelty is claimed;
no prior public attack specifically against TOT was located in searches
performed through 2026-10-13.

[Full-Distance Syndrome Decoding](attacks/full-distance-syndrome-decoding/)
(ePrint 2023/1956) exposes the 125-coordinate support of its basic signing map:
the corresponding public `Hstar` columns are exactly those lying in
`Col(R)`. Public elimination recovers a map `U` with `Hstar*U=R`. From one
ordinary signature, an attacker transfers the syndrome equation to an unsigned
target and searches a 25-bit affine correction for the required weight 343.
The retained full Level-I attack and eight-target adversarial review passed; a
fresh-context implementation also forged 5/5 wholly fresh keys with one query
per key, taking at most 13.376 seconds per attack and 22,016 KiB peak RSS in
the complete sequential run. No author implementation was located, so the
result is scoped to an independently documented reconstruction of the paper's
mathematical KeyGen/Sign/Verify relation. No previous public attack against
the exact ePrint 2023/1956 scheme was located in searches completed on
2026-10-14; this is a bounded negative result.

[SSD](attacks/ssd/) (ePrint 2022/1698, standard SSD1760 mode) publishes a
242-by-1760 binary verification matrix but accepts any response of weight 473
through 513 satisfying the public syndrome equation. The attacker row-reduces
that matrix, fixes 363 of its 1,518 free coordinates to one, and solves the 242
pivot coordinates for each fresh public message target. In the paper's
random-oracle model, the resulting pivot weight lies in the accepted interval
with exact probability about 0.93037 per distinct message, so the attack is an
efficient existential message-search forgery with zero signing queries. The
primary and hostile adversarial runs passed on full-size fresh keys. A
separately written implementation then forged 5/5 independently generated
full-rank keys using six public hash queries in total, with all honest,
changed-message, mutation, wrong-key, and exact weight-boundary controls
behaving as required. The result does not claim a universal or fixed-message
forgery, LVK coverage, or rank-deficient-key coverage. No previous public
attack against the exact SSD scheme was located in searches completed on
2026-10-14.

[HPPK DS](attacks/hppk-ds/) (ePrint 2023/1768) accepts a complete
all-zero signature for every message and structurally valid public key under
the ordinary Equation (28) verifier. Each complete SHA-256, SHA-384, or
SHA-512 hash is split into four field-sized segments, so the forgery contains
four `(F,H)=(0,0)` pairs. Direct substitution makes every derived `U_ij(H)`
and `V_ij(F)` coefficient zero and reduces each verifier comparison to `0=0`.
The paper-level reproducer covered all three target rows and all fifteen
benchmark rows; fresh-context evidence covered 72/72 complete paper
forgeries and 192/192 pinned-Go attacker checks, with zero signing queries.
The Go source is separate source-specific corroboration and is not an exact
implementation of an advertised row. A September 2026 public-key-only
forgery was found against a materially divergent HPPK-labelled implementation
whose signature supplies `{F,H,U,V}`. That related result does not execute the
paper's `{F,H}`-only verifier, and the bounded no-prior-attack conclusion is
limited to the exact Equation (28) construction.

[Jevil](attacks/jevil/) (ePrint 2026/1103, current fourth revision) exposes
four authenticated field values at each initial zk-WHIR opening. Across
ordinary signatures, 32,768 distinct outer positions determine all four
degree-below-32,768 Reed--Solomon rows and the committed signing state. The
primary run recovered that state from 641 ordinary signatures and produced an
ordinary-verifier-accepted signature on an unqueried message; a separately
written fresh-context implementation repeated the full endpoint on a new key
with 650 signatures and a second untouched-source verifier. Both stay below
the allowed 1,023 queries and do not use the paper's advertised 1,024th-
signature recovery. No prior public practical signing attack against this
exact current profile within the query budget was located through 15 October
2026. The package separately discloses a May 26 pre-publication root-binding
forgery fix and a June 2 public non-power-of-two Merkle-helper finding without
a located signing consequence for this profile; it makes no broad first-attack
claim.

[EagleSignV3](attacks/eaglesignv3/) (ePrint 2024/1234, current second
revision) leaks centered-modulus wrap labels through public `r` at the
paper-level Ring-L2 row because `q=59393 < 4*gamma2=65536`. The labels yield
sparse ternary constraints that recover `D`; when public `T` is a unit, a
publicly testable condition estimated for 98.29% of keys, they also give the
equivalent key `G=T^-1(A+D)` and fresh signing. Both counted one-key trials
used all 40,000 outputs returned by Algorithm 4, including outputs rejected by
the ordinary verifier, and each produced an accepted fresh-message signature;
the independent pipeline took 296.09 seconds and 221,272 KiB on one worker.
The claim is paper-level because no exact V3 source, canonical codec, or
known-answer vector was located. Earlier EagleSign V1/V2 attacks use different
response relations; no prior public exact-V3 attack was located through 15
October 2026, and no technique-novelty or absolute-priority claim is made.

[DualMS 2.0](attacks/dualms-2/) (ePrint 2026/1941, retained current body)
permits a public-key-only fresh-message forgery because the verifier hint can
absorb its rounded reconstruction: choose `w`, query
`c=Hsig(w,message,aggpk)`, set `z=r=rbar=0`, and choose `h` so verification
reconstructs `w`. The primary and independent implementations accepted
forgeries with zero signing queries at both advertised rounded Table-6 rows.
The independent run needed four `Hsig` queries for `n=32` and one for
`n=1024`, took 28.16 seconds, and used 252,432 KiB on one worker. Exact moduli
come from the paper-linked artifact; no author-wire or source-native
acceptance is claimed. No prior public exact-target attack was located through
16 October 2026; the package credits NGCC CS `sign-07-2` as a different-scheme
hint-absorption analogue and makes no technique-novelty claim.

[FABS](attacks/fabs/) (ePrint 2026/022, current) admits a universal
fresh-message forgery because the literal Figure 1 KP-ABS verifier proves a
relation with public witnesses but does not bind `A`, `B`, and `C` to an
issued credential or the responses to valid policy reconstruction. Setting
`A=B=g1`, `C=g2`, `beta=0`, `k=1`, and every `delta_i=0` yields a nonidentity
transcript with one `H0` query and no key-generation or signing query. The
primary model accepted the full 100-attribute all-AND endpoint, and an
independent Arkworks BN254 implementation accepted both 100-attribute attack
forms in 5/5 fixed setup checks while rejecting eight controls per check; the
run took 3.77 seconds and 31,744 KiB on one worker. The result covers Figure 1
KP-ABS, not SP-ABS or anonymity, and makes no exact author-backend or byte-codec
claim. No prior public exact-target attack was located through 18 October
2026, and no technique novelty is claimed.

[Iceberg](attacks/iceberg/) (ePrint 2026/1757 v1) binds a session identifier
to one message in its security game but leaves the attacker-chosen outer
MuSig2 context unbound across honest members. With one corrupt member, the
attacker queries each of the three honest members once under the same SID and
message while changing only the cosigner nonce. Interpolation yields three
complete group partial signatures whose public full-rank equations recover
both fixed nonce scalars and the group signing key. The recovered key then
produces an ordinary BIP340 signature on a never-queried message with no
honest participation. The exact pinned-source C run and an independently
written secp256k1 reproduction both passed, including rank, parity, raw-share,
and changed-message controls; the independent replay took 0.95 seconds wall and
15,360 KiB on one worker. The result claims no novelty for its known component
techniques, and no prior public report of the complete Iceberg-specific attack
was located through 18 October 2026.

[BLS DS2 (Definition 33)](attacks/bls-2p-aiso-as/) (ePrint 2026/1394, retained current preprint) reveals an honest BLS public key before accepting the corrupt participant's key. A zero-query attacker registers `X_E=beta*P-X_A`, making the direct-addition aggregate equal `beta*P`, and signs any fresh message as `beta*H(m)`. The unchanged paper-linked BLS12-381 ordinary verifier accepted; a sealed fresh-context reproduction passed 32/32 honest keys with all controls rejecting. The claim is limited to the direct-addition Definition 33 instantiation and expressly excludes Theorem 1, Figure 6, central honest `KeyGen`, proper DKG, the artifact's normal lifecycle, and deployments. Rogue-key cancellation is standard prior art credited to BGLS, Bellare--Neven, Boneh--Drijvers--Neven, and CFRG BLS guidance; no technique novelty is claimed, and no earlier public report of this exact-target application was located through 18 October 2026.

[CUBE](attacks/cube/) (ePrint 2026/920, initial/current) omits nonidentity checks for its three proof points. Setting `A_bar`, `B_bar`, and `U` to the BN254 identity and `s=t=u_gamma=0` satisfies both ordinary verification equations for every challenge and attribute vector, yielding a zero-signing-query fresh-message Sys-EUF-CMA forgery. Primary and fresh-context Arkworks reproductions passed for the five-word source and paper-complete address/nullifier profiles, with honest and mutation controls rejecting as expected. Read-only historical simulation also passed at the author-listed Sepolia addresses; no transaction or source-to-runtime bytecode claim is made. Generic BBS nonidentity validation is prior art, no technique novelty is claimed, and no earlier public CUBE attack was located through 18 October 2026.

[DSS-MS](attacks/dss-ms/) (ePrint 2026/041, current landing-visible body) publishes an unreduced integer mask `S_x=A*sk_s`, then recomputes `S'_x=A'*sk_s` after `Join` while retaining `PK_s`. A GCD of retained public epochs equals `sk_s` when `gcd(A,A')=1`, and the public key validates the candidate. With one valid signature, the recovered sanitizer scalar retargets its chameleon-hash component to a distinct `m'` while preserving `(R,z)`, producing a fresh full message accepted by the source-equivalent ordinary BLS12-381/SHA-256 verifier. The exact `n=3000`, `Join(+20)` primary run took 34.81 seconds. An independent eight-seed full-profile run recovered after one Join in 7/8 trials; the retained residual-2 trial recovered after the third Join at 3,060 sanitizers. All resulting forgeries and controls passed in 372.77 seconds and 27,136 KiB peak RSS on one worker. The result recovers sanitizer capability rather than the signer key, changes only the sanitizable component, does not guarantee one-Join recovery, and makes no compiled-author-binary claim. The GCD method has related prior art, no technique novelty is claimed, and no earlier public exact-target attack was located through 18 October 2026.

[Constant-Size LRS](attacks/constant-size-lrs/) (ePrint 2025/1174 revision 2) omits the ordered ring from the optimized SMA base challenges. After fixing 254 public coefficient-bearing KGO pairs, their orientation represents any BN254 residue and cancels the sole unavailable SRS coefficient without search. The attack constructs real SMA/KZG, ccGro16, and CPlink objects and a complete `Signature<Bn254>` accepted on a fresh message by the unchanged author verifier, while the attacker key is absent from the 1,024-member KGO permutation. The independent attack-only run used zero signing queries, took 1.16 seconds and 18,856 KiB on one worker, and rejected changed-message and post-transcript ring controls. No outer signature codec was located in the pinned commit, so typed-verifier acceptance—not a 687-byte wire artifact—is claimed. Apart from this project's own post-result public conditional analysis, no prior independent public substantive exact-target attack was located through 30 November 2026; no general technique novelty is claimed.

[Higher-Bit Approximate-ISIS](attacks/higher-bit-approx-isis/) (ePrint 2022/1144, explicit matrix Construction 1) exposes an exact-uniform compressed `n`-by-`n` public block over `Z_32`. When that block is invertible modulo two—an exact `prod_i(1-2^-i)`, approximately 28.88%, of honest keys—a zero-query attacker solves a coefficientwise-ceiled fresh hash target and places the solution in signature coordinates `[n,2n)`. The resulting canonical residual coefficients lie in `[0,2047]`, and deterministic bounds pass the printed `s`, displayed norms, and Section-6.4 threshold floor for TW-1 and TW-2 under unsigned and centered conventions. Primary full-row runs took 0.27 and 1.08 seconds; a separate implementation independently reproduced both rows and controls. The claim is paper-level and excludes TW-3, an all-keys claim, author code or codecs, and the underdefined Ring endpoint. No prior public exact-target attack was located through 1 December 2026, and no general technique novelty is claimed.

[D-James](attacks/d-james/) (ePrint 2026/1650, exact cited source at `mjosaarinen/xdjames@4328ab3`) exposes a two-dimensional hidden Gabidulin parent in the public Dragon cross tensor. Public recovery and HFE-IP completion produced an equivalent signer and a nonzero canonical fresh-message signature accepted by the unchanged `d-james-128-q5` source verifier with zero signing queries. A prospectively sealed 1/1 fresh-key run took 323.254 seconds summed stage wall time and 250,880 KiB peak RSS on one worker; changed-message, mutation, zero, and malformed-encoding controls rejected, and independent validation and hostile review passed. The claim is limited to the homogeneous zero-target, no-`N`, unrestricted-coordinate source endpoint and explicitly excludes the materially different printed revision 7, other rows, and an all-key theorem. Patarin--Roullet's distinct 8 October MinRank-S note and the component methods are credited, and no absolute priority claim is made.

## Conditional finding summaries

[Sphinx-in-the-Head](attacks/sphinx-in-the-head/) (ePrint 2024/649, frozen
PDF) retains the exact Appendix-E.2 zero-extension identity and its reproduced
typed-model consequence. The 2026-11-30 reassessment found no normative
dispatcher establishing that Appendix E.2 governs the outer
`sid=H1(msg||str)` call; the official source is component-only and supplies no
outer mapping, complete group verifier, tracing path, codec, or relevant KAT.
The result is therefore conditional on that outer-H1 policy and is not counted
as a verified non-frameability attack.

See [methodology](METHODOLOGY.md), [attack-history methodology](docs/attack-history-methodology.md), [publication policy](docs/publication-policy.md), [reproducibility](REPRODUCIBILITY.md), and [AI disclosure](AI_DISCLOSURE.md).
