# Classification

- `VERIFIED_ATTACK`: passed full technical, adversarial, independent-reproduction,
  history, and publication review. Human verification is not a classification gate.
- `CONDITIONAL_FINDING`: a reproduced algebraic, implementation-branch, or
  specification-level result whose stated condition or missing legitimate-verifier
  endpoint prevents it from being counted as a verified practical design attack.
  The evidence is retained and the unmet gate is stated adjacent to the finding.
- `AUDITED_NO_PRACTICAL_ATTACK`: scoped hypotheses were tested without a qualifying practical result.
- `QUEUED`: eligible for, or undergoing, screening or audit.
- `KNOWN_ATTACK_EXCLUDED`: a prior public substantive attack against this scheme was located.
- `IMPRACTICAL`: the identified path exceeds the project's practical compute bounds.
- `DUPLICATE_ACTIVE_AUDIT`: currently delegated to another active audit in the workspace.
