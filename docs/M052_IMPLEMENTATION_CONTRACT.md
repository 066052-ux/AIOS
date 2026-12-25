# KEE M052 — Implementation Contract and Deterministic Test Vectors

Status: implementation contract draft; no runtime code or production security guarantee.
Parent design: `docs/M052_INDEPENDENT_TRUST_ANCHOR_PROTOCOL.md`.
Tracking: Issue #36. This document narrows the first implementation increments so they can be independently reviewed and tested.

## 1. Scope and non-goals

The first implementation target is a deterministic in-process test anchor plus protocol primitives. It is not a cloud service, production key-management integration, or claim of independent trust until the anchor process, storage, administration, and signing keys are deployed in a separate trust domain.

The implementation must not change M048 audit append semantics, M049 full integrity verification, M051 task lifecycle verification, or current MCP authorization. No network transport is required in the first increment.

## 2. Package boundaries

Keep protocol code independent from SQLite and host frameworks:

- `kee.anchor.models`: immutable typed envelope, receipt, stream-head, and verification-result models.
- `kee.anchor.canonical`: strict parsing, canonical serialization, digest framing, and schema validation.
- `kee.anchor.crypto`: algorithm allow-list, signer/verifier interfaces, Ed25519 implementation, and key-policy model.
- `kee.anchor.service`: transactional anchor-service interface and deterministic in-process implementation.
- `kee.anchor.client`: submit/query/retry orchestration; no direct ownership of tenant authorization.
- `kee.anchor.outbox`: local persistence adapter and state transitions; transaction integration with existing audit store is a later gated increment.
- `kee.anchor.verify`: read-only local-versus-anchor comparison and structured report.

These are proposed boundaries, not assertions that these modules already exist. Before implementation, inspect the current package layout and adapt names without creating duplicate abstractions.

## 3. Canonical envelope contract

Protocol: `kee.anchor.checkpoint.v1`.

Required JSON object keys (exact spelling):
`protocol`, `tenant_id`, `stream_id`, `sequence`,
`previous_checkpoint_sha256`, `local_head_sha256`, `event_count`,
`digest_version`, `schema_version`, `created_at`, `producer_id`,
`key_id`, `signature_algorithm`.

Validation:
- UTF-8 only; top-level value must be an object.
- Reject duplicate object keys, NaN/Infinity, invalid UTF-8, unpaired surrogates, and unknown/missing keys.
- Identifiers are non-empty bounded strings; reject control characters and whitespace-only values. Length limits must be constants and tested.
- `sequence` is an integer >= 1; booleans are not integers for this field.
- `event_count` is an integer >= 1; booleans are rejected.
- `previous_checkpoint_sha256` is null iff sequence is 1; otherwise it is lowercase 64-character hexadecimal.
- `local_head_sha256` is lowercase 64-character hexadecimal.
- `digest_version` and `schema_version` are positive integers.
- `created_at` is RFC 3339 UTC with an explicit `Z`; it is informational and never used to determine ordering.
- `signature_algorithm` must match an explicit allow-list entry; unknown values fail closed.
- Canonicalization must be deterministic and version-pinned. Do not silently change canonical JSON behavior under the same protocol version.

Signature is carried separately from the unsigned envelope, so the digest input has one unambiguous representation. Do not allow a caller-provided digest to override a locally recomputed digest.

## 4. Digest and signature framing

Define byte-level domain separators as UTF-8 literals ending in one NUL byte:

- Checkpoint digest domain: `KEE:ANCHOR:CHECKPOINT:V1\0`
- Receipt digest domain: `KEE:ANCHOR:RECEIPT:V1\0`

For an envelope:
`checkpoint_digest = SHA256(domain || canonical_json(envelope))`.

For a receipt:
`receipt_digest = SHA256(receipt_domain || canonical_json(receipt_without_signature))`.

The signer signs the 32 raw digest bytes using Ed25519; verification uses the public key selected by the receipt/envelope `key_id` and the locally configured trust policy. Hex encodings are lowercase. Do not sign a hex string in one code path and raw digest bytes in another.

The protocol must pin canonical JSON rules explicitly: UTF-8, lexicographically sorted object keys, no insignificant whitespace, no NaN/Infinity, no duplicate keys, and stable JSON string escaping. Number fields are integers only; floats are not permitted in v1 envelopes or receipts.

## 5. Receipt contract

Required unsigned receipt fields:
`protocol`, `tenant_id`, `stream_id`, `sequence`,
`previous_checkpoint_sha256`, `checkpoint_sha256`, `local_head_sha256`,
`event_count`, `receipt_id`, `anchor_key_id`,
`signature_algorithm`, `anchored_at`.

The receipt signature is separate from the unsigned receipt object. Receipt validation must bind every field back to the submitted envelope. `anchored_at` is informational, not sequence authority. A receipt with a different tenant, stream, sequence, predecessor, checkpoint digest, local head, or event count is invalid.

The service must persist the accepted checkpoint and its logical receipt before returning success. Exact duplicate submission returns the same logical receipt. Same tenant/stream/sequence with a different checkpoint digest is a permanent conflict.

## 6. Anchor service state and atomicity

The deterministic test anchor stores one head per (tenant_id, stream_id), plus immutable checkpoint and receipt records.

Acceptance must be serialized per stream and atomic:
1. Authenticate the producer through an injected test policy (production authentication remains a host responsibility).
2. Validate envelope structure, signature, producer/key authorization, and scope.
3. For genesis, require sequence 1 and null predecessor.
4. For a successor, require sequence = current sequence + 1 and predecessor = current checkpoint digest.
5. If the same sequence and same digest already exists, return the original logical receipt.
6. If the same sequence has another digest, reject as conflict.
7. Persist checkpoint, receipt, and stream head in one transaction.
8. Return the receipt only after commit.

The in-process test adapter must provide deterministic hooks for timeout/failure before commit and after durable commit but before response delivery. Hooks belong only in test fixtures; never add production failpoints.

## 7. Local outbox state machine

States:
- `locally_committed_unanchored`
- `anchor_pending`
- `anchored`
- `anchor_conflict`

Allowed transitions:
- local event + outbox row commit atomically -> `locally_committed_unanchored`
- scheduler claims submission -> `anchor_pending`
- valid signed receipt verified and persisted -> `anchored`
- deterministic protocol/signature/scope/sequence mismatch -> `anchor_conflict`
- retryable timeout/unavailability -> remain pending (or return to pending with retry metadata); never mark anchored

Each outbox item stores the exact immutable envelope bytes or enough immutable fields to reproduce byte-identical canonical bytes, the computed digest, attempt metadata, and any verified receipt. A retry after an ambiguous timeout must reuse the same sequence and exact envelope. It must query/reconcile before allocating a successor. No silent retry loop; use bounded exponential backoff with jitter and observable attempt limits.

Outbox state transitions must be compare-and-swap or transactionally guarded. Concurrent workers must not submit different payloads for one stream sequence.

## 8. Structured verification result

The read-only verifier returns a typed result, not a boolean:
- `verified`
- `unanchored`
- `pending`
- `conflict`
- `anchor_unavailable`
- `invalid_signature`
- `local_chain_invalid`
- `rollback_detected`

The report includes tenant/stream, local sequence/head/event count, anchor sequence/head, last verified receipt ID, and a machine-readable reason code. Avoid exposing private key material or sensitive event payloads.

## 9. Deterministic adversarial test matrix

At minimum, tests must assert both outcome and unchanged state on rejection:

1. Valid genesis and valid successor.
2. Exact duplicate returns the original logical receipt.
3. Same-sequence different-digest conflict.
4. Sequence gap, stale sequence, wrong predecessor, fork and replay.
5. Wrong tenant, stream or producer scope.
6. Missing/extra fields, duplicate JSON keys, malformed UTF-8, invalid Unicode, non-object JSON, NaN/Infinity, float in integer fields, boolean in integer fields.
7. Invalid signature, unknown algorithm, unknown key ID, revoked key.
8. Receipt substitution across tenant/stream; receipt field mutation; receipt signature corruption.
9. Key rotation overlap and historical receipt verification under versioned trust policy.
10. Timeout before acceptance; timeout after durable acceptance but before response.
11. Retry after ambiguous timeout returns one logical checkpoint/receipt, not a second sequence.
12. Crash/restart between local commit, remote acceptance, receipt delivery and local receipt persistence.
13. Concurrent submissions for one stream; concurrent submissions for separate streams.
14. Local SQLite rewrite with recomputed local hashes conflicts with independently retained anchor head.
15. Local backup restore behind the anchor is reported as rollback.
16. Anchor outage preserves pending/unanchored status; it never fabricates anchored status.
17. Corrupt or deleted local receipt is detected by re-querying and verifying the anchor receipt.
18. Anchor state rollback is only claimed detectable when a second independent trust channel/checkpoint exists.

For every test, record expected and observed tenant, stream, sequence, checkpoint digest, local head, receipt ID, and final state. Test failures must not be normalized into generic success.

## 10. Canonicalization and crypto test vectors

Before implementation is accepted, commit fixed fixtures containing:
- canonical envelope UTF-8 bytes;
- checkpoint digest hex;
- Ed25519 public key and test-only private seed;
- signature bytes and hex;
- canonical receipt bytes;
- receipt digest and signature;
- malformed variants and expected rejection reason.

Generate fixture values once using an independently reviewed reference script, then freeze them in the repository. Unit tests must compare implementation output to frozen constants; do not compute expected values by calling the same production helper under test. Test private keys must be clearly marked and never reused outside tests.

This document intentionally does not invent digest/signature constants. They must be generated and independently cross-checked during the implementation PR.

## 11. Implementation gates

Gate A — pure protocol primitives: schemas, strict parsing, canonicalization, digest framing, frozen vectors, Ed25519 sign/verify.
Gate B — deterministic test anchor: durable transactional store, sequence/predecessor enforcement, immutable receipts, idempotency and failure injection.
Gate C — local outbox: migration, state machine, retry/reconciliation, concurrency and crash/restart tests.
Gate D — read-only verifier and CLI.
Gate E — production adapter only after host identity, independent service operations, KMS/HSM custody, key lifecycle, retention/privacy, monitoring and incident recovery are specified.

Each gate gets its own reviewable change and CI evidence. Do not combine all gates into one large PR. Do not merge or release as part of this work.

## 12. Explicit guarantees and limits

A valid receipt proves that the configured anchor signing key attested to the checkpoint fields under the configured protocol. It does not prove event truth, legal non-repudiation, or correct key custody. Detection of local rewrite depends on the anchor and verification trust domain remaining independent. Simultaneous compromise or rollback of both domains is outside the guarantee unless a third independent checkpoint channel is deployed.

No reduction of M048/M049/M051 integrity checks is permitted as part of M052.
