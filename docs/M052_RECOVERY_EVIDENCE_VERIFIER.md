# M052 F7F — Recovery Evidence Verifier

Status: read-only orchestration and deterministic contract tests. This is not a production recovery authorization service.

## Purpose

F7F joins existing M052 evidence layers into one fail-closed recovery decision:

1. Verify the authority-signed anti-rollback manifest against pinned public keys.
2. Require a complete manifest scope and verify external entries against exact scope, count and Merkle root.
3. Verify a quorum evidence object for every tenant/stream in the manifest.
4. Verify the manifest predecessor chain.
5. Verify external publication, retention and inclusion evidence.
6. Verify witness gossip observations and peer-head consistency.
7. Compare recovered local state with the externally committed snapshot and verifier high-water.
8. Return a read-only recovery classification.

## Trust boundary

The verifier accepts injected callbacks for manifest-chain, publication, gossip and quorum verification. These callbacks must perform actual cryptographic, identity, freshness, policy and scope checks over the raw evidence. A callback returning true is a trusted-provider assertion; it is not itself proof that the provider is secure or independently administered.

The quorum evidence map is nested by tenant_ref then stream_ref to avoid ambiguous delimiter-based identifiers. It must cover every manifest entry exactly once. The provider must validate the witness signatures, distinct witness identities, policy threshold, key versions, stream/sequence binding and conflict rules.

The publication provider must verify actual external receipts, inclusion proofs, retention evidence and manifest binding. The gossip provider must validate signed peer statements, challenge freshness, peer identity/key policy, observation history and conflicts. The chain provider must validate every predecessor digest and authority signature back to a trusted genesis or independently pinned checkpoint.

## Decision semantics

- `recovery_consistent`: all evidence layers verified and recovered state matches the committed snapshot; `safe_to_restore=true` means the evidence comparison permits a separately controlled restore operation. It does not execute the restore.
- `rollback_detected`: one or more recovered streams are behind the externally committed snapshot.
- `uncheckpointed_progress`: local state is ahead of the last externally committed snapshot.
- `checkpoint_equivocation`: same stream position or epoch binds conflicting evidence.
- `authority_rollback_suspected`: supplied manifest epoch is below verifier high-water.
- `recovery_pending`: a required evidence provider is unavailable.
- `external_durability_unproven` / `checkpoint_chain_invalid`: publication or chain validation cannot be established.

Any malformed or invalid cryptographic evidence raises a rejection and never authorizes recovery. Provider outages raise a pending result. No persistent state is mutated, and verifier high-water is never advanced by this module.

## Explicit non-goals

- No automatic database restore, overwrite, rollback or repair.
- No automatic high-water mutation.
- No claim of independent witness operators or external ARCA custody.
- No built-in cloud KMS/HSM, WORM, IAM, transparency-log or network transport implementation.
- No claim that a locally generated test fixture constitutes real-world external evidence.

## Test coverage

The tests cover valid read-only decisions, local rollback detection, signature/digest tampering, missing quorum scope, quorum failure, publication provider outage, invalid gossip evidence and manifest rollback relative to verifier high-water.

GitHub Actions results validate deterministic tests only. Production acceptance requires real provider integrations, independent trust administration, deployment tests, backup/restore drills, failure injection and operator-reviewed threat-model evidence.
