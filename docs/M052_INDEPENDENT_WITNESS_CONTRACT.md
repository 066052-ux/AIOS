# M052 Independent Witness Contract

Status: Gate F7 protocol design. This document defines a proposed witness boundary for detecting anchor rollback and equivocation. It does not implement a witness service or claim that any independent witness is deployed.

## 1. Purpose

The remote anchor signs receipts for accepted checkpoints. A signed receipt proves that the holder of the anchor signing key signed that receipt; by itself, it does not prove that the anchor operator has not later restored an older database or shown different histories to different clients.

An independent witness retains and signs observations of anchor receipts and stream heads under a separate administrative authority. A verifier compares the latest witness acknowledgements with its independently retained state.

The witness is not a replacement for the anchor and must not accept unsigned producer checkpoints as authoritative. It witnesses already accepted, independently verifiable anchor receipts.

## 2. Trust model

A witness is useful only if its storage, signing key, administrators, backup and monitoring are outside the anchor operator's effective control.

A second process, schema, database, container or cloud project administered by the anchor operator is not an independent witness.

For stronger equivocation resistance, deploy multiple independently administered witnesses. Define a quorum policy before use; do not imply that one witness tolerates compromise of that witness.

## 3. Witness input

The caller submits the complete anchor receipt and its anchor signature, together with the anchor public-key version or a resolvable key identifier.

The witness MUST independently verify the anchor receipt signature against a pinned/trusted anchor public key before recording it. It MUST validate the receipt schema and bind at least:

- protocol version;
- tenant ID;
- stream ID;
- sequence;
- checkpoint digest;
- predecessor digest;
- event count and local-head digest, where present in the receipt schema;
- anchor signing key ID;
- exact anchor receipt digest;
- anchor receipt signature.

The witness MUST NOT trust caller-supplied tenant identity or key material as a trust root. The witness derives the tenant authorization context from its own authenticated caller identity and policy.

## 4. Witness record

The witness creates a canonical record with the following logical fields:

| Field | Meaning |
|---|---|
| protocol | Fixed witness protocol identifier and version |
| witness_id | Stable identity of this independently operated witness |
| tenant_id | Tenant bound by witness authorization |
| stream_id | Exact stream identifier from verified anchor receipt |
| sequence | Monotonic anchor sequence |
| checkpoint_sha256 | Digest accepted by the anchor |
| predecessor_sha256 | Previous checkpoint digest, or protocol-defined genesis value |
| anchor_key_id | Anchor receipt signing-key version |
| anchor_receipt_sha256 | Digest of the exact canonical anchor receipt |
| previous_witness_record_sha256 | Previous witness record digest for this tenant/stream |
| observed_at | Witness observation time in canonical UTC format |
| witness_key_id | Witness signing-key version |

The witness signs the protocol-defined canonical witness-record digest with its own independently controlled signing key. The witness signature and exact canonical record are returned and durably retained.

The witness record is not a substitute anchor receipt. It attests that this witness observed and accepted a particular already-signed anchor receipt.

## 5. Acceptance and idempotency rules

For each (tenant_id, stream_id), a witness maintains one monotonic accepted head.

1. The first accepted record must satisfy the protocol-defined genesis sequence and predecessor rules.
2. The next record must be exactly the previous sequence plus one and must reference the previous checkpoint digest.
3. Re-submitting the exact same anchor receipt for the already accepted sequence returns the exact original witness record and signature.
4. A different checkpoint digest or anchor receipt digest for an already accepted sequence is an equivocation conflict.
5. A lower sequence is a rollback conflict.
6. A gap, wrong predecessor, tenant mismatch, invalid anchor signature, unknown anchor key or malformed receipt is rejected.
7. A witness MUST NOT replace a previously accepted record with a caller-supplied alternative.
8. An ambiguous timeout is pending, not success. The caller retries the exact same signed anchor receipt and relies on idempotency.
9. A witness signing-provider failure MUST NOT advance the witness head or persist a partially signed witness record.

The witness's persistence transaction must bind the witness record, signature and new head atomically, or use an equivalent recoverable protocol with explicit pending states and reconciliation.

## 6. Quorum and verifier policy

A deployment configures a fixed witness set and explicit threshold, for example M of N. The threshold is a policy decision based on independence and availability, not a hard-coded universal value.

A verifier MUST:

- verify each witness signature using an independently pinned witness public-key version;
- verify each witness record binds the exact anchor receipt and stream position;
- retain the highest accepted witness sequence and digest outside the anchor operator's control;
- reject a lower sequence or conflicting digest for the same stream/sequence;
- require the configured quorum for the relevant security level;
- treat missing, unavailable or disagreeing witnesses as pending/conflict according to explicit policy, never silently as success.

A quorum protects only to the extent that the witnesses are genuinely independent. If all witnesses share one cloud administrator, identity provider, signing authority or backup administrator, the assumed quorum independence is false.

## 7. Equivocation detection limits

A witness can detect a fork only if conflicting histories are presented to the same witness or if independent verifiers compare witness acknowledgements.

For stronger guarantees:

- witnesses should gossip or reconcile signed heads through an independently controlled channel;
- clients should retain acknowledgements and compare them across sessions/devices;
- witness operators should publish signed head summaries or inclusion proofs to a separately administered append-only channel;
- conflicting observations for the same tenant/stream/sequence must trigger an auditable security incident.

Do not claim global non-equivocation from a single witness that has not been independently observed.

## 8. Time semantics

observed_at records the witness's claimed observation time. It is not automatically a trusted timestamp authority.

If legal or regulatory timestamp assurance is required, integrate a separately qualified timestamp authority and bind its token to the witness record digest. Otherwise document clock synchronization, time-source controls and the residual risk of witness clock compromise.

## 9. API contract (logical)

A concrete transport may expose:

- POST /v1/witness/receipts — submit and witness a verified anchor receipt;
- GET /v1/witness/streams/{stream_id}/head — retrieve the current signed witness head;
- GET /v1/witness/streams/{stream_id}/records/{sequence} — retrieve an exact historical witness record.

Every endpoint requires authenticated caller identity and tenant authorization. Responses are strictly schema-validated, bounded in size, and independently signature-verifiable. Transport, authentication, authorization, rate limits and TLS must be specified by the deployment contract.

## 10. Key lifecycle and recovery

- Witness signing keys are distinct from anchor signing keys.
- Witness private keys are non-exportable and controlled by the witness operator.
- Public-key versions are published through a trust channel independent of the witness service endpoint.
- Old witness public keys remain available for historical signature verification.
- Rotation uses an explicit overlap and cutover record.
- Revocation is forward-looking unless a separately documented compromise policy says otherwise.
- Backups, restore authority and audit retention are independent of the anchor operator.
- After restore, witness heads are reconciled against independently retained signed heads; lower or conflicting state prevents normal acceptance until incident review.

## 11. Failure semantics

| Condition | Required outcome |
|---|---|
| Invalid anchor receipt signature | Reject; no state change |
| Unknown/revoked anchor key | Reject or require trusted key-history recovery; no state change |
| Wrong tenant authorization | Deny; no state change |
| Exact duplicate | Return original witness record/signature |
| Conflicting same sequence | Terminal equivocation conflict |
| Lower sequence | Rollback conflict |
| Sequence gap / predecessor mismatch | Conflict; no state change |
| Witness signer unavailable | Retryable failure; no head advancement |
| Witness storage unavailable | Retryable failure; no success acknowledgement |
| Quorum not reached | Pending or fail closed according to configured assurance policy |
| Witness disagreement | Security conflict requiring reconciliation |

## 12. Integration with KEE outbox

The KEE client lifecycle becomes:

1. Commit local event/checkpoint and enqueue remote-anchor submission in one local transaction.
2. Submit the exact signed checkpoint to the anchor.
3. Verify the returned anchor receipt using the pinned anchor public key.
4. Persist the verified anchor receipt and mark the anchor stage complete.
5. Submit the exact anchor receipt plus signature to the configured independent witnesses.
6. Verify each signed witness acknowledgement and enforce the configured quorum.
7. Mark the checkpoint witnessed only after the configured quorum is verified and durably recorded locally.
8. On timeout, preserve a pending state and retry the exact same request; never synthesize success.
9. On fork, rollback or witness disagreement, enter a terminal security-conflict state and require explicit reconciliation.

The existing anchored state must not be silently redefined to mean witnessed. Witness status is a separate assurance dimension.

## 13. Required tests before implementation acceptance

- Canonical witness-record digest and fixed signature vectors.
- Valid anchor receipt accepted and independently verifiable witness acknowledgement returned.
- Invalid anchor signature, unknown key and wrong tenant rejected.
- Exact retry returns byte-for-byte identical witness record and signature.
- Same-sequence conflicting receipt rejected without changing the head.
- Lower sequence, sequence gap and predecessor mismatch rejected.
- Concurrent submissions produce one accepted winner.
- Witness signer failure and database failure do not advance the head.
- Restart preserves witness records, signatures and monotonic head.
- Witness key rotation preserves historical verification.
- Restore-to-old-backup is detected against an independently retained head.
- Multi-witness quorum, timeout, disagreement and unavailable-witness behavior tested.
- Client-side outbox reconciliation never marks witnessed before verifying the configured quorum.

## 14. Current status and next implementation gate

This document is a protocol proposal. No witness API, witness database, witness signer, quorum coordinator or KEE outbox witness state is implemented by this contract.

Gate F7 implementation should begin only after selecting the trust model and deployment ownership for the first witness. A local SQLite witness may be used as a deterministic test adapter, but must never be described as an independent production witness.
