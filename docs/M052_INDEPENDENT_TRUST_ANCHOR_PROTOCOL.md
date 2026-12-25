# KEE M052 — Independent Trust Anchor Protocol

Status: design draft; not production implementation. Issue #36. Dependencies: M048 audit, M049 verification, M051 lifecycle integrity.

## 1. Decision

Local SQLite history is locally verifiable, not an independent trust root. A separately administered Anchor Service stores and signs monotonic checkpoints per tenant-scoped stream. Its storage, administration, and signing-key custody must be outside the local KEE database writer's trust domain.

Protocol identifier: `kee.anchor.checkpoint.v1`. Initial signature suite: Ed25519, with explicit algorithm allow-list and key ID. Unknown algorithms fail closed; no fallback on verification failure.

## 2. Threat model

Assuming the anchor trust domain remains uncompromised, the protocol detects local history rewrite, deletion, truncation, or fork after anchoring; replay/rollback; sequence gaps; tenant/stream substitution; and changed event-chain heads.

It does not prove that submitted business events were true, protect events before anchoring, prevent denial of service, or survive simultaneous compromise of the local database and anchor/key custody. A signature proves key use, not business truth or proper key custody. Wall-clock time is metadata, not ordering authority.

## 3. Components and trust boundaries

- KEE Local Store: SQLite audit/task history plus durable anchor outbox.
- Embedding Host: authenticates callers, assigns tenant scope, and authorizes stream ownership. MCP transport identity alone is not the tenant trust root.
- Anchor Client: submits canonical envelopes, persists receipts, retries, and reconciles after restart.
- Anchor Service: independently stores each stream head, enforces sequence/predecessor rules transactionally, and signs durable receipts.
- Verifier: read-only validation of local chains and receipts against independently configured trust roots.

Private signing keys must not be stored in KEE SQLite. Prefer KMS/HSM-backed signing or an independently controlled signing service. The anchor service must not be administered by the same principal able to rewrite the local database.

## 4. Canonical checkpoint envelope

Strict UTF-8 canonical JSON; reject duplicate keys, non-finite numbers, invalid Unicode, malformed digests, and unknown required fields. Required fields:

| Field | Meaning |
|---|---|
| `protocol` | `kee.anchor.checkpoint.v1` |
| `tenant_id`, `stream_id` | Host-authorized opaque scope; stream IDs are never reused |
| `sequence` | Positive monotonic sequence within the stream |
| `previous_checkpoint_sha256` | Prior accepted checkpoint digest; null only at genesis |
| `local_head_sha256` | Verified local event-chain head |
| `event_count` | Number of events covered |
| `digest_version`, `schema_version` | Local chain and schema versions |
| `created_at` | RFC 3339 UTC informational timestamp |
| `producer_id` | Host-authorized producer identity |
| `key_id`, `signature_algorithm` | Explicit key and allow-listed algorithm |

Checkpoint digest: `SHA256("KEE:ANCHOR:CHECKPOINT:V1\\0" || canonical_json(envelope_without_signature))`. Sign the digest using the configured producer-signing policy. The Anchor Service independently authenticates/authorizes the producer; it must not trust a caller-supplied tenant ID without binding it to authenticated credentials.

## 5. Anchor acceptance and receipt

Anchor-side acceptance is one durable transaction: authenticate producer; validate envelope/signature; lock current stream head; require genesis sequence 1 with null predecessor or require next sequence exactly current+1 and predecessor equal current checkpoint digest; reject conflicting digest at an existing sequence; persist checkpoint and receipt; only then return the signed receipt.

Receipt binds protocol, tenant, stream, accepted sequence, checkpoint digest, local head, predecessor, receipt ID, anchor key ID, algorithm, and anchor timestamp. Anchor signs a domain-separated canonical receipt digest.

An exact duplicate `(tenant, stream, sequence, digest)` returns the original logical receipt. Same sequence with another digest is a conflict, never an overwrite. A stream is uniquely scoped by tenant and stream IDs.

## 6. Local state machine and non-atomic boundary

Local commit and remote acceptance are not atomic. The outbox row must be written in the same SQLite transaction as the local event/head commit.

States: `locally_committed_unanchored` -> `anchor_pending` -> `anchored`; deterministic scope, signature, sequence, predecessor, or digest mismatch becomes `anchor_conflict`. Retryable transport/service errors remain pending with bounded exponential backoff and jitter. Never mark anchored until the signed receipt and every envelope binding have been verified and persisted locally.

If remote acceptance succeeds but the response is lost, retry the exact same envelope/idempotency key. After restart, query the anchor by tenant/stream/sequence or idempotency key and reconcile. Do not allocate a new sequence just because a response was lost. Manual conflict recovery must be an auditable operator action, not a rewrite of the old checkpoint.

## 7. Keys and rotation

Trust configuration pins algorithms, key IDs, public keys/certificates, validity windows, and revocation state. Rotation publishes/trusts the new public key before use; receipts retain the actual key ID. Historical verification uses the recorded key and versioned trust-policy history. Revocation and compromise handling must distinguish prospective revocation from a key compromised in the past. Do not silently re-sign historical receipts. Algorithm changes require a versioned protocol/suite.

## 8. Verification interfaces

Illustrative API: `submit_checkpoint(envelope)`, `get_stream_head(tenant_id, stream_id)`, `get_receipt(tenant_id, stream_id, sequence)`, `verify_local_against_anchor(tenant_id, stream_id)`.

Illustrative read-only CLI: `kee anchor status --tenant ID --stream ID`; `kee anchor verify --tenant ID --stream ID`; `kee anchor reconcile --tenant ID --stream ID --dry-run`.

Reports distinguish `verified`, `unanchored`, `pending`, `conflict`, `anchor_unavailable`, `invalid_signature`, and `local_chain_invalid`; never return only an ambiguous boolean. Mutating reconciliation requires explicit operator intent and emits an audit record.

## 9. Recovery and operations

- Anchor outage: retain explicit pending/unanchored state and expose backlog age/count. High-assurance deployments may fail closed after a configured unanchored window.
- Lost receipt: retry exact envelope or query idempotency key.
- Local backup restore: compare restored chain to independently retained anchor head; a database behind the anchor is a rollback.
- Anchor restore: a service cannot prove its own storage was not rolled back. Use independently retained checkpoints, external monitoring, or a second trust channel.
- Key compromise: suspend key, preserve evidence, establish a new trust epoch, and require independently authorized recovery.
- Privacy: anchor opaque identifiers, counts, versions, and digests only; define retention/deletion policy before production.
- Monitor pending count/age, retry rate, conflicts, signature failures, latency, availability, sequence gaps, and reconciliation results.

## 10. Required adversarial tests

Use a deterministic local test anchor with durable test storage and failure injection. Test genesis, valid successor, exact duplicate, same-sequence conflict, out-of-order/gap/stale/replayed/forked/rollback checkpoints, wrong tenant/stream, malformed and duplicate-key JSON, unknown protocol/algorithm, invalid/revoked signatures, key rotation, and cross-tenant receipt substitution.

Inject timeout before acceptance and after durable acceptance but before response; crashes before submit, after remote acceptance, and before local receipt persistence; restart/reconciliation; concurrent writers/submissions; local database rewrite with recomputed local hashes; local restore behind anchor; anchor restore/rollback detection using a second trust channel; receipt corruption/deletion; anchor outage; and no-false-anchored-state assertions.

Each test records expected/observed sequence, checkpoint digest, local head, receipt ID, and final state.

## 11. Implementation sequence

1. Review threat model, stream identity, producer authorization, key custody, retention, and outage policy.
2. Freeze typed envelope/receipt schemas and canonicalization test vectors.
3. Implement deterministic in-process test anchor and verifier.
4. Implement durable outbox, state machine, and crash/restart reconciliation.
5. Add signed receipts and versioned key policy.
6. Add read-only verification API/CLI.
7. Add production adapter only after host identity, KMS/HSM, service durability, monitoring, and incident recovery are specified.
8. Run adversarial suite and independent threat-model review.

## 12. Acceptance

- Trust root and key custody are outside the local SQLite writer's trust domain.
- Anchor sequence/head updates are atomic and durable.
- Non-atomic local/remote boundary is explicit and recoverable.
- Retries are idempotent; conflicts fail closed.
- Rewriting local SQLite and recomputing local hashes is detected when it conflicts with independently retained checkpoints.
- Receipt verification binds tenant, stream, sequence, predecessor, checkpoint digest, and local head.
- Rotation, revocation, restore/rollback, and crash/restart tests pass.
- No weakening of M048/M049/M051 checks and no claims of protection if both trust domains are compromised.

Non-goals: production anchor service implementation, cloud-vendor selection, legal non-repudiation claims, or changes to current local audit semantics.