# M052 Durable Producer Key Registry

Status: durable reference adapter and contract; not an external identity provider or production security certification.

## Interface boundary

The anchor service consumes a resolver contract:

`resolve(tenant_id, producer_id, key_id, at_time) -> 32-byte Ed25519 public key`

Resolution is scoped to the exact tuple `(tenant_id, producer_id, key_id)`. Unknown, not-yet-valid, expired, or revoked keys fail closed.

## SQLite reference adapter

`SQLiteProducerKeyRegistry` provides:
- File-backed persistence of public keys and validity metadata.
- Idempotent registration; conflicting reuse of a key identity is rejected.
- One-way, timestamped revocation.
- Key rotation by registering a new key ID while retaining the old key for historical verification during the overlap window.
- Reopen/restart durability tests.
- No private-key input or storage.

The registry database is separate from the anchor receipt database when configured with a different path. Merely using two SQLite files on the same host does not establish an independent trust domain.

## Production deployment requirements

A production resolver should be independently administered from the KEE writer and anchor operator, with:
1. Authenticated and authorized registration/revocation operations.
2. Durable audit trail for key lifecycle changes.
3. Strong tenant isolation and least-privilege access.
4. Backup, restore, monitoring, availability and incident response.
5. Key version pinning and documented overlap windows.
6. Revocation propagation and cache invalidation guarantees.
7. Protection against rollback of registry snapshots and unauthorized database replacement.

The reference SQLite adapter does not implement an administrative API, external IAM, signed registry snapshots, anti-rollback anchoring, or independent operator controls. Do not describe it as a production external registry.

## Rotation semantics

Old and new public keys may coexist under distinct key IDs. New checkpoints use the new key ID after producer rollout; historical receipts/checkpoints remain verifiable with the old public key. Revocation prevents new checkpoint acceptance at or after the revocation timestamp; it does not rewrite historical receipts.

## Failure behavior

The anchor service must reject an unknown, expired, not-yet-valid, or revoked key. Registry I/O errors must propagate and fail closed; they must never fall back to an unscoped global key mapping in a production configuration.
