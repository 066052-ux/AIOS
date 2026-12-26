# M052 F7E-C: Transparency Tree Head Domain Verifier Adapter

## Purpose

This phase adds a pure, transaction-bound verifier callback for the
`transparency_tree_head` unified state domain. It does not add a second
persistence layer. Accepted tree-head high-water state is stored by
`UnifiedVerifierStateStore` in the same transaction as the other verifier
domains.

## Candidate protocol

The canonical candidate object has the exact fields:

- `protocol`: `kee.verifier.transparency.tree_head.v1`
- `log_id`, `sequence`, `previous_tree_head_sha256`
- `tree_size`, `tree_root_sha256`, `log_key_id`
- `manifest_epoch`, `manifest_sha256`, `receipt_sha256`
- `policy_id`, `policy_sha256`, `scope`

The candidate subject must equal the out-of-band pinned log ID. Candidate
sequence must equal the object sequence. Candidate predecessor digest must
equal `previous_tree_head_sha256`.

Evidence has the exact fields `protocol`, `receipt`, and
`consistency_proof`. The receipt digest is domain-separated SHA-256 over the
complete canonical receipt including its signature.

## Verification

1. Resolve the Trust Policy from either the exact same-batch Trust Policy
   candidate or the accepted transaction record. A same-batch policy candidate
   is independently verified by the existing transaction-bound policy verifier
   before its registry is used. An accepted policy snapshot is re-verified
   against its embedded history and accepted Approver Root chain.
2. Resolve the log public key only from the verified policy's immutable
   `StaticTransparencyLogKeyRegistry`.
3. Verify Publication Receipt identity, manifest digest, epoch, key validity,
   Ed25519 signature and RFC 6962 inclusion proof.
4. Compare all receipt tree-head fields and the full receipt digest with the
   candidate object.
5. For genesis, require out-of-band `bootstrap_authorized=true`, no predecessor,
   and no consistency proof.
6. For later heads, require the exact accepted predecessor, contiguous sequence,
   strictly increasing tree size, non-decreasing manifest epoch, and a valid
   RFC 6962 consistency proof from the previous accepted root.

The callback returns `VerifiedDomainState` bound to the exact candidate.
It does not mutate state, perform network I/O, or persist data.

## Cross-domain and batch semantics

The adapter may consume an exact Trust Policy candidate in the same batch,
because it independently verifies that candidate against the accepted
Approver Root snapshot before using its policy-derived registry. The normal
Trust Policy callback must still run as part of the unified batch, and any
failure aborts the entire batch.

The adapter does not accept a same-batch, unaccepted prior tree-head candidate
as a predecessor. Tree-head sequence N must extend the accepted sequence N-1
record. This avoids trusting a candidate merely because it appears in the
batch.

## Security boundaries

- Trust Policy genesis keys, policy identity, scope, minimum threshold and
  Approver Root pins remain out-of-band verifier inputs.
- Genesis tree-head bootstrap authorization is a local verifier configuration
  decision, not a cryptographic proof. Production bootstrap authorization must
  be protected independently.
- Receipt `issued_at`, policy `accepted_at`, and verifier
  `verification_time` are not trusted time sources.
- The adapter verifies a receipt's inclusion and tree consistency; it does not
  independently operate or witness a Transparency Log.
- The manifest digest is bound to the signed receipt but its ARCA Manifest
  contents and authority authorization are verified in the ARCA Epoch phase.
- Unified SQLite state is a local reference implementation, not independent
  production custody, WORM storage, remote quorum durability, KMS/HSM custody,
  or a production deployment.

## Tests

Coverage includes policy-derived key resolution, invalid/untrusted log
signatures, receipt tampering, policy digest mismatch, inclusion-proof failure,
out-of-band genesis bootstrap, accepted predecessor binding, tree growth,
consistency proof validation, and same-batch Trust Policy verification.
