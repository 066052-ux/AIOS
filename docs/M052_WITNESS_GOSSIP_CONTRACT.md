# M052 Witness Gossip and Reconciliation Contract

Status: Gate F7C protocol contract. This document specifies peer-to-peer exchange and conflict handling. It is not an implementation, deployment attestation, or proof that independently operated witnesses exist.

## 1. Objective and non-goals

Witness gossip lets independently administered witnesses and verifiers compare signed observations of the same tenant stream. It is intended to expose split views, stale restores, equivocation, and inconsistent witness histories that a single witness may not observe.

Gossip is a detection and evidence-exchange mechanism. It is not:
- a replacement for the M-of-N witness quorum;
- a source of new witness votes;
- a consensus protocol that elects a canonical history;
- proof that peer operators are independent;
- a trusted timestamp service;
- permission to overwrite a witness's accepted head.

A peer statement received through gossip MUST NOT be treated as an accepted witness record unless its witness signature, key version, policy scope, and record chain independently verify.

## 2. Trust and deployment boundaries

Each peer has:
- a stable witness identity;
- an independently pinned witness public-key history;
- its own administrative, signing-key, storage, backup, and monitoring authority;
- an authenticated peer identity for transport;
- a durable local observation log that the other peer cannot rewrite.

The peer transport identity and the witness-record signing identity are separate concepts. TLS or mutual TLS authenticates a network endpoint; it does not by itself prove that the endpoint controls the witness signing key or that its operator is independent.

A gossip mesh operated by one administrator is one administrative trust domain, regardless of node count. Policy distribution and key publication MUST be protected independently from the KEE writer and anchor operator.

## 3. Signed head statement

A witness periodically publishes a canonical signed head statement for a specific tenant and stream. Protocol identifier:

`kee.anchor.witness.head.v1`

The canonical statement contains exactly:
- `protocol`: fixed protocol identifier;
- `witness_id`: stable witness identity;
- `witness_key_id`: signing-key version;
- `tenant_id`, `stream_id`: exact scope;
- `sequence`: highest accepted witness sequence;
- `checkpoint_sha256`: accepted checkpoint digest;
- `anchor_receipt_sha256`: digest of the exact accepted anchor receipt;
- `witness_record_sha256`: digest of the exact signed witness record;
- `previous_witness_record_sha256`: predecessor witness-record digest, null only at genesis;
- `head_generation`: positive, strictly increasing generation for this witness and stream;
- `issued_at`: canonical UTC timestamp;
- `policy_id`: policy context used when publishing the statement.

The witness signs the domain-separated SHA-256 digest of the canonical statement using its own Ed25519 key. The domain separator MUST be distinct from checkpoint, anchor receipt, witness record, quorum, and gossip challenge domains.

A head statement is an attestation of the witness's current view, not a replacement for the underlying witness record. The recipient MUST retrieve or receive the referenced witness record and verify its signature and digest. A head statement MUST NOT be accepted if the referenced record is missing or does not match the statement.

## 4. Freshness challenge and replay protection

A receiver creates a fresh challenge containing:
- `protocol`: `kee.anchor.witness.gossip.challenge.v1`;
- `requester_id`;
- `responder_id`;
- `tenant_id`, `stream_id`;
- cryptographically random `nonce` of at least 256 bits;
- `issued_at`;
- bounded `expires_at`.

The responder returns:
1. its signed head statement;
2. the exact witness record referenced by that statement;
3. the required contiguous record chain from the requester's last acknowledged record, if one exists;
4. a responder signature over the canonical challenge digest, head-statement digest, and response payload digest.

The receiver verifies the nonce, requester/responder binding, expiry policy, responder key version, statement signature, record signature, and payload digest. A challenge nonce MUST be single-use and retained long enough to reject replay. Clock validity is a secondary control; nonce freshness and durable generation/sequence tracking are primary replay controls.

A replayed old but correctly signed head statement is still historical evidence. It MUST NOT roll back the receiver's retained high-water mark.

## 5. Record-chain reconciliation

Each witness record already binds:
- tenant and stream;
- sequence and checkpoint digest;
- exact anchor-receipt digest;
- previous witness-record digest;
- witness identity and key version.

To advance a receiver from a previously retained record at sequence `s` to a peer head at sequence `n`, the peer MUST provide every required intervening record, or a separately specified verifiable consistency proof. The receiver verifies:
1. every record signature under the pinned key version for that witness;
2. tenant and stream remain unchanged;
3. sequence increments exactly by one;
4. each predecessor digest equals the prior record digest;
5. the final record digest equals the signed head statement;
6. the anchor receipt binding is valid under the pinned anchor key history;
7. any quorum requirements are evaluated separately under the active quorum policy.

A missing record, gap, invalid signature, wrong predecessor, or unknown key version results in `reconciliation_pending` or `security_conflict`; it MUST NOT be silently skipped.

The protocol MAY later define compact Merkle consistency proofs for large histories. Such proofs require a separately versioned specification and test vectors; they are not implied by this contract.

## 6. Conflict classification

The receiver compares the peer's verified observation with its durable local high-water state.

| Condition | Classification | Required action |
|---|---|---|
| Exact same sequence and same record digest | `consistent` | Retain peer observation and freshness proof |
| Higher sequence with a valid contiguous chain | `peer_ahead` | Append observation; advance local peer high-water only after full verification |
| Lower sequence than previously retained peer head | `peer_rollback_suspected` | Preserve both statements; alert; do not lower high-water |
| Same tenant/stream/sequence but different checkpoint or receipt digest | `equivocation_conflict` | Preserve both signed records; open security incident |
| Same sequence and checkpoint but different witness-record digest | `witness_record_conflict` | Preserve both; investigate witness key, timestamp, or record canonicalization |
| Missing chain, invalid signature, or unknown key | `reconciliation_pending` or `verification_failed` | Do not advance state |
| Peer unavailable or timeout | `peer_unavailable` | Retry with backoff; do not infer consistency |

No conflict path may overwrite a previously retained observation. Conflicting evidence is append-only and must preserve the exact signed bytes or canonical objects, signatures, key identifiers, source peer, challenge, and local receipt time.

A peer reporting a lower sequence is not automatically malicious: it may be stale, recovering, or partitioned. It is nevertheless a rollback signal requiring reconciliation. A same-position signed digest conflict is stronger equivocation evidence.

## 7. Durable observation state

A gossip implementation MUST maintain a durable, append-only observation ledger outside the anchor operator's control. At minimum each observation records:
- local observer identity and policy version;
- peer witness identity and key version;
- tenant and stream scope;
- challenge nonce and challenge digest;
- canonical head statement and signature;
- witness record(s) and signatures, or immutable content-addressed references;
- response digest and responder challenge signature;
- classification and verification result;
- local observed time and software/protocol version.

The ledger MUST distinguish:
- the observer's own accepted witness head;
- the last verified head observed from each peer;
- the highest sequence observed for each peer and stream;
- unresolved conflicts and pending chain gaps.

The gossip ledger is not the KEE outbox and does not itself mark a checkpoint `witnessed`. Quorum acceptance remains a separate verification result.

## 8. Transport and operational requirements

A deployment MUST define:
- authenticated peer discovery and an allowlisted witness membership policy;
- mutual TLS or an equivalently reviewed authenticated transport;
- tenant/stream authorization for every request;
- request and response size limits;
- rate limits, connection limits, timeouts, bounded retries, and jittered backoff;
- replay-resistant challenges and nonce retention;
- key rotation, revocation, and historical verification behavior;
- encrypted storage and independent backup of observation ledgers;
- monitoring for peer lag, stale statements, sequence rollback, forks, signature failures, and unresolved conflicts;
- incident ownership and evidence-retention procedures.

Gossip MUST be asynchronous and non-blocking for the anchor write path. An unavailable peer MUST NOT cause a valid already-anchored receipt to be misreported as witnessed; the KEE outbox remains pending until its separate quorum policy is satisfied.

## 9. Security invariants

1. Never lower a retained peer high-water mark because of a received message.
2. Never overwrite or discard conflicting signed observations.
3. Never count a gossip response as an additional witness signature.
4. Never infer independence from different process, host, account, or key labels alone.
5. Never accept a head statement without verifying its witness record and chain.
6. Never silently skip sequence gaps or predecessor mismatches.
7. Never mark a checkpoint `witnessed` from gossip consistency alone.
8. Never let the anchor or KEE writer administer all witness keys, peer membership, and observation ledgers.
9. Treat peer unavailability as unknown, not as agreement.
10. Preserve sufficient signed evidence for independent incident review.

## 10. Required acceptance tests

- Valid signed head statement and exact witness record are accepted.
- Invalid head signature, witness-record signature, key version, or policy binding is rejected.
- Challenge nonce is bound to requester, responder, tenant, stream, and one response only.
- Replayed response cannot lower the peer high-water mark.
- Valid higher head with a complete contiguous chain advances the peer observation.
- Missing record, gap, wrong predecessor, and wrong terminal digest do not advance state.
- Lower peer sequence is retained as rollback evidence without replacing the previous high-water mark.
- Same-position conflicting receipt digest preserves both signed observations and raises an equivocation conflict.
- Same-position differing witness-record digest is separately classified.
- Duplicate gossip messages are idempotent and do not create additional quorum votes.
- Peer timeout and partition remain pending/unavailable, never treated as consistency.
- Storage failure does not discard already received conflict evidence or falsely report reconciliation success.
- Restart preserves peer high-water marks and unresolved conflicts.
- Key rotation validates historical records while rejecting unknown or revoked forward-use keys according to policy.
- Cross-tenant and cross-stream gossip access is denied.

## 11. Implementation gates

F7C acceptance requires:
- protocol schema and fixed canonicalization/signature vectors;
- verifier and challenge-response implementation;
- append-only observation storage and per-peer high-water tracking;
- deterministic conflict classification;
- failure-injection, replay, partition, restart, concurrency, and cross-tenant tests;
- a deployment plan demonstrating genuinely separate administrative trust domains.

F7C does not complete the external anti-rollback requirement. F7D must independently protect the latest known heads and observation-ledger checkpoints from the witness service's own administrators and restore path.

## 12. Explicit residual risks

- A compromised witness signing key can create apparently valid statements for that witness.
- Colluding or commonly administered witnesses can coordinate a split view.
- A network partition can delay detection; absence of a conflict message is not proof of consistency.
- Signed timestamps depend on witness clocks unless a separate timestamp authority is used.
- A verifier whose own observation ledger is rolled back may lose its detection history; F7D addresses this with an independently controlled anti-rollback reference.
- This contract alone provides no runtime, deployment, availability, or security certification.
