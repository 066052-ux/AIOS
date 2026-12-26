# M052 F7E — Anti-Rollback Publication Coordinator

Status: implementation contract and reference orchestration. This is not a production ARCA deployment or security certification.

## Objective

Connect the F7D signed manifest and Merkle primitives to the external publication and verifier high-water interfaces. The coordinator is the only path that may return `externally_checkpointed` from this package layer.

The coordinator deliberately does not implement a cloud storage vendor, WORM retention, external timestamp authority, KMS/HSM, independent verifier database, IAM, or deployment automation.

## Required inputs

A snapshot entry is eligible only when:

- `quorum_verified` is exactly `true`;
- `unresolved_conflict_count` is zero;
- the entry passes the F7D exact schema and digest validation;
- its tenant/stream tuple is included exactly once in the declared manifest scope.

The coordinator derives the next epoch from the injected verifier high-water source. It binds the previous manifest digest and signs the exact canonical manifest using the injected authority signer. The signed manifest is then independently verified against pinned authority public keys before publication.

## Publication contract

The injected append-only publication provider must return a mapping containing:

- `status`: `stored` or `already_published`;
- `epoch`: exact requested epoch;
- `manifest_sha256`: exact requested digest;
- `durable`: boolean true, backed by external durable acceptance;
- `retention_confirmed`: boolean true, backed by the configured retention policy;
- `publication_receipt_sha256`: lowercase 64-character SHA-256 digest;
- `log_position`: non-empty immutable external log position.

The injected evidence verifier must validate the actual publication receipt, inclusion proof, retention evidence, and binding to the signed manifest. Merely returning the fields above is not proof. The callback/provider is trusted deployment code and must be independently reviewed.

## State transition

1. Validate all snapshot entries and reject missing quorum or unresolved conflicts.
2. Read the verifier's current high-water epoch and digest.
3. Construct and sign the next manifest, binding the previous digest.
4. Verify the authority signature against pinned out-of-band public keys.
5. Publish the exact canonical payload using idempotency key `m052-arca:{epoch}:{manifest_sha256}`.
6. Require externally durable acceptance and confirmed retention.
7. Verify publication receipt and inclusion/retention evidence.
8. Only then advance verifier high-water.
9. Return `externally_checkpointed` only after all prior steps succeed.

If the publication provider is unavailable, durability is false, retention is unconfirmed, proof verification fails or the high-water update fails, the coordinator does not claim success. If publication was durable but high-water update failed, retry the exact same snapshot inputs, including the original `created_at`, so the same manifest digest and idempotency key are reproduced.

## Local reference adapters

`SQLitePublicationStore` intentionally returns `durable: false`; the coordinator rejects it as an external durability source. `SQLiteVerifierHighWater` is useful for deterministic tests but is not independent anti-rollback custody. Combining two SQLite files on one host does not create separate trust domains.

## Validation coverage

The tests cover:

- successful epoch progression and previous-manifest binding;
- exact idempotent retry after a simulated verifier high-water outage;
- rejection of local SQLite publication as externally durable;
- quorum-missing and unresolved-conflict rejection before publication;
- invalid inclusion evidence and provider outage without high-water advancement;
- mismatched publication digest rejection.

## Production acceptance still required

- independently administered ARCA signer and key lifecycle;
- append-only/WORM storage with externally verifiable inclusion and retention receipts;
- independent verifier high-water service and recovery protection;
- provider-specific authentication, authorization, audit, monitoring and alerting;
- backup/restore drills, failure injection and incident-response exercises;
- operator evidence proving administrative separation from KEE, anchor and witness systems.

Passing CI validates the orchestration contract and deterministic tests only. It does not establish production durability, administrative independence, WORM retention, or resistance to host/operator compromise.
