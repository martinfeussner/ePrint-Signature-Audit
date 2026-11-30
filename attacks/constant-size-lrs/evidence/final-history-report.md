# Final exact-target attack-history recheck — Constant-Size LRS

Search date: 2026-11-30 UTC  
Public-search cutoff: 2026-11-30T14:33:38Z  
Role: Project Charter sections 7, 11, 41, and 44  
Verdict: **PASS**

## Verdict

`PASS_NO_INDEPENDENT_PRIOR_PUBLIC_EXACT_TARGET_ATTACK_LOCATED`

Apart from this project's own post-result public package, no independent
public substantive attack against ePrint `2025/1174` revision 2 was located
in the searches performed through the cutoff above. No searched source
publicly demonstrated a practical full-parameter secret/equivalent-witness
recovery with fresh signing or an efficient fresh-message forgery accepted by
this target's intended verifier.

The project's own public Constant-Size LRS package is an exact-target analysis
and must not be hidden. It does **not** make this a prior-art failure:

- the authenticated private project finding is dated
  `2026-10-23T19:46:46Z`;
- the project's first public commit appeared later, at
  `2026-10-23T23:59:04Z` (`4f7a2f4954b2d071b1b4a7f7e2efee116d36db11`);
- the corrective public commit at `2026-11-30T13:45:03Z`
  (`9a7805d189451de92fb8b59a054a28e15f37a704`) reclassified that package as
  `CONDITIONAL_FINDING`; and
- the new private full-author-verifier execution was recorded later, at
  `2026-11-30T14:20:34Z`.

Thus the public package is this project's post-private-result self-publication,
not an earlier or independent public attack. It also preceded the stronger
full-verifier materialization on 2026-11-30, so publication wording must say
"apart from this project's own post-result public analysis" rather than imply
that no exact-target public material exists today.

This is a bounded public-search conclusion, not proof that no private,
deleted, embargoed, unindexed, or future result exists. It passes only the
Charter's scheme-specific history question. It is not a publication approval
and does not claim novelty of the attack technique.

## Cautious publication wording

Use:

> Apart from this project's own post-result public conditional analysis, no
> prior independent public substantive attack against ePrint 2025/1174
> revision 2 was located in the searches performed through 2026-11-30.

If an exact time boundary is useful, replace the final date with
`2026-11-30T14:33:38Z`. Do not say "first attack ever," "no public analysis
exists," or that the ring-permutation technique itself is novel.

## Frozen target

- Title: *Efficient Constant-Size Linkable Ring Signatures for Ad-Hoc Rings
  via Pairing-Based Set Membership Arguments*.
- Authors: Min Xie, Zhengzhou Tu, Man Ho Au, Junbin Fang, Xuan Wang, and Zoe
  Lin Jiang.
- ePrint: `2025/1174`, revision 2 of 2, dated 2025-11-24.
- DOI: `10.1145/3719027.3744830`; ACM CCS 2025, pages 858--872.
- Aliases checked: Constant-Size LRS, XTA, `lrs-v2`, `lrs_se`, the short
  title, and the author repository `TuZhengzhou/lrs-v2`.
- Profile: BN254, `n=m=1024`, BabyJubJub/MiMC91, optimized KZG-backed SMA,
  ccGro16, and CPlink.
- Authenticated paper SHA-256:
  `4badb60ab91e825303575acea02ddad0d8bc7bc9fe883aef4dc694323a56d2d6`.
- Author-source pin:
  `b312e41b069857209eb680c156692bb5d2b456b4`.

The intake delivery and intake manifests, the October final-recheck seal, and
the October independent-reproduction seal replayed successfully from their
own directories before this adjudication. The official ePrint record still
identifies revision 2 as the last of two revisions and carries no withdrawal,
target-specific correction, erratum, or attack notice.

## Criterion and scope

A public result would fail this gate if it credibly demonstrated against this
particular scheme a Charter-qualifying practical signing compromise: secret
or equivalent signing-witness recovery with fresh signing, or an efficient
fresh-message forgery accepted by the intended verifier. Exact-target
substantive attacks were separated from:

- attacks on LLRing, Threshold Ring Referral, DualDory, or other LRS schemes;
- generic KZG, powers-of-tau, accumulator, Groth16, CPlink, MiMC, BN254, or
  BabyJubJub caveats;
- papers that merely cite, compare, extend, or reuse the target's ideas;
- corrections to a citing paper's own construction; and
- private project evidence and this project's later self-publication.

No cryptanalysis was performed in this lane and no attack code was executed.
The author repository and public audit repository were inspected read-only.
No author or third party was contacted.

## Search coverage and findings

### Exact identity, revision, and correction channels

The following current public records resolve to the frozen work and expose no
independent attack or target correction:

- official ePrint record: <https://eprint.iacr.org/2025/1174>;
- DOI: <https://doi.org/10.1145/3719027.3744830>;
- DBLP: <https://dblp.org/rec/conf/ccs/XieTAF0J25>;
- PolyU institutional record:
  <https://research.polyu.edu.hk/en/publications/efficient-constant-size-linkable-ring-signatures-for-ad-hoc-rings/>;
- author repository: <https://github.com/TuZhengzhou/lrs-v2>;
- author/institution pages: <https://homepage.hit.edu.cn/jianglin> and
  <https://carc.hitsz.edu.cn/info/1022/3181.htm>; and
- Ask Cryptography exact topic:
  <https://askcryp.to/t/resource-topic-2025-1174-efficient-constant-size-linkable-ring-signatures-for-ad-hoc-rings-via-pairing-based-set-membership-arguments/24485>.

The Ask Cryptography topic remained the system-created resource post with
zero replies and 26 views. Exact-title, DOI, ePrint-ID, author, correction,
forum, talk, slide, blog, and video searches produced target metadata,
mirrors, summaries, or unrelated false positives, not an independent attack.

### Author repository and GitHub disclosure channels

Read-only GitHub checks found:

- public and active `TuZhengzhou/lrs-v2`, last pushed
  `2026-01-22T02:51:47Z`;
- head commit `b312e41b069857209eb680c156692bb5d2b456b4` and no later fix or security
  commit;
- zero all-state issues and zero all-state pull requests;
- zero releases; discussions disabled; one fork; and
- no exact-title, exact-ePrint-ID, or attack-mechanism hit in global GitHub
  issues, pull requests, or commits.

Global GitHub code searches found the author implementation, bibliographic
lists, and this project's own public audit package. The only code-search hit
combining the target identity with the ring-permutation mechanism was the
project package itself. No independent repository, proof of concept, issue,
or disclosure was located.

### This project's public package

The public repository
<https://github.com/martinfeussner/ePrint-Signature-Audit/tree/9a7805d189451de92fb8b59a054a28e15f37a704/attacks/constant-size-lrs>
is exact-target public material. Its timing and provenance control its
classification:

1. private authenticated result: `2026-10-23T19:46:46Z`;
2. initial public commit `4f7a2f4...`: `2026-10-23T23:59:04Z`;
3. corrective public commit `9a7805d...`: `2026-11-30T13:45:03Z`; and
4. new private full-verifier experiment: `2026-11-30T14:20:34Z`.

At the search cutoff, the public package called itself an "adaptive
ring-permutation algebraic candidate," set `publication_status` to
`CONDITIONAL_FINDING`, and explicitly did not count the result as a verified
attack. This source is classified `project_self_publication_after_private_result`,
not independent public prior art. It does not change the PASS verdict, but it
must be disclosed in any present-tense history statement.

### Citation-index union

Current index observations disagreed, as expected for recent literature:

- OpenAlex work `W4416549545`: cited-by count 4, record updated
  `2026-11-23T12:01:36.302904`;
- Crossref: cited-by count 2, 42 references, empty relation object;
- Semantic Scholar citation endpoint: three returned citing works; and
- OpenCitations: zero returned citations at check time.

The direct union contained five relevant citing/comparative works:

1. **Balla--Chaidos, *Revisiting Linkable Ring Signatures with Logarithmic
   Verification Complexity***, ePrint `2025/1375`, PKC 2026. This remains the
   strongest false positive. It attacks LLRing and Threshold Ring Referral,
   not ePrint 2025/1174. Its current revision's correction concerns the proof
   of its own new protocol.
2. **CAnonize: A Compact Anonymous Survey Protocol**, PoPETs 2026,
   DOI `10.56553/popets-2026-0127`. It cites the target as related compact LRS
   work and reports no target compromise.
3. **Xiangyu Liu, *Traceability for Free: Traceable Ring Signatures
   Revisited***, ePrint `2025/1807`. Its target mention is comparative; the
   proof flaws discussed in that paper concern Wei et al. schemes, not XTA.
4. **Papadopoulos--Tang--Xin, *Morphic Accumulators and Applications***,
   ePrint `2026/1202`, CRYPTO 2026. It develops a different GUO accumulator
   and ring-signature construction. Its revisions correct its own material,
   not the target.
5. **Ding et al., *Efficient Linkable Ring Signatures with Constant Size and
   Verification via SecretDraw***, ESORICS 2026,
   DOI `10.1007/978-3-032-38708-0_20`. This is the one citation delta since the
   October recheck. It contrasts the target's hash-based membership/in-circuit
   costs and proposes a new construction. Its attack note names the
   Balla--Chaidos LLRing variants, not the target.

SecretDraw is new-to-this-recheck related work, not an exact-target attack.
The index-count disagreement is a coverage limitation, not an attack signal.

### Mechanism and outcome search

The search combined the exact title, short title, ePrint ID, DOI, aliases,
repository, and every author with the candidate's distinguishing public-search
vocabulary:

- adaptive ring, terminal ring, permutation, pair orientation, pair swap;
- missing coefficient, missing power, omitted degree `n+1`, absent SRS power;
- KZG/SMA soundness, false membership, outside key, set membership;
- zero signing query, fresh-message forgery, and verifier acceptance; and
- the public package title phrases "Constantly Out of Order" and
  "ring-permutation forgery."

Highly specific mechanism searches returned either no result or the project's
own package. Broader searches returned only the target, related constructions,
the Balla--Chaidos attacks on other LRS schemes, and numeric/acronym noise.

### Forums, blogs, talks, and discussion

Exact-target searches covered Ask Cryptography, PubPeer, Crypto Stack
Exchange, Reddit, Hacker News, Google Groups, IETF/moderncrypto-style mail
archives, Ethereum Research, ZK Research, ZKProof, slides, talks,
presentations, seminars, and videos. No independent exact-target attack was
located. The detailed literal query families are preserved in `QUERY_LOG.md`.

## Before-result and later-public adjudication

| Event | UTC | Classification |
|---|---:|---|
| Sibling prior-art bundle sealed | 2026-10-23T18:58:38Z | Private project evidence |
| Authenticated finding delivered | 2026-10-23T19:46:46Z | Conservative private-result boundary |
| October final history recheck closed | 2026-10-23T22:09:41Z | Private gate evidence |
| Project's initial public attack-package commit | 2026-10-23T23:59:04Z | Post-result self-publication |
| Public corrective reclassification | 2026-11-30T13:45:03Z | Self-public conditional analysis |
| Full author-verifier experiment | 2026-11-30T14:20:34Z | New private strengthening |
| Current public-search cutoff | 2026-11-30T14:33:38Z | This bounded recheck |

No located independent source disclosed the exact attack before the
conservative private-result boundary. No independent exact-target disclosure
was located between that boundary and the current cutoff. The project's own
public package is not counted against itself, but remains a mandatory wording
qualification.

## Deltas since the 2026-10-23 recheck

- OpenAlex now exposes four citations rather than two.
- SecretDraw is a newly located citing construction; it is not an attack.
- Balla--Chaidos and Morphic Accumulators have later revisions, but their
  corrections remain internal to those works.
- The author repository still has no issue, pull request, release, security
  notice, or post-January commit disclosing a target break.
- The project's public package now exists and has been correctively
  reclassified as conditional. This is self-publication, not missed external
  prior art.
- No independent qualifying exact-target attack was newly located.

## Limits

- The conclusion is bounded to public, indexed, and accessible material
  searched through `2026-11-30T14:33:38Z`; it does not cover later hours of
  2026-11-30.
- Private, deleted, embargoed, paywalled-only without exposed metadata,
  unindexed, or future disclosures can remain invisible.
- Search engines and scholarly indexes lag and disagree. OpenAlex returned
  four citations, Crossref two, Semantic Scholar three, and OpenCitations
  zero.
- Google Scholar had no stable unauthenticated programmatic interface
  available in this lane.
- The direct Semantic Scholar target call was rate-limited (HTTP 429), though
  its citation endpoint returned three records.
- Some ePrint PDF endpoints returned HTTP 403 to automated retrieval. Official
  landing records, current mirrors, publisher records, and locally
  authenticated target bytes supplied compensating coverage.
- The GitHub connector did not expose every discussions/tags/forks endpoint
  uniformly. Repository metadata reports discussions disabled; issues,
  pulls, releases, commit history, global issue/pull/commit/code queries, and
  the prior fork/tag record were inspected.
- General web search did not reliably surface the project's public attack
  title even though GitHub code search found the package, illustrating index
  lag and why this is not an exhaustive-web proof.

## Gate effect

History gate: **PASS**. No independent prior public exact-target attack was
located. This report does not waive any other Charter requirement. In
particular, the new full-author-verifier result still requires the separate
independent reproduction and Publication Review gates before any promotion or
new public claim.
